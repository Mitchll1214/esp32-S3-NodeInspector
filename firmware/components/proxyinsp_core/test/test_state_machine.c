/* Power-loss and life-cycle contracts for the system state machine.
 *
 * The firmware requirement is blunt: after any power-up the device is IDLE and
 * performs no collection or checking, whatever it was doing when power was
 * lost. These tests encode that contract so a refactor cannot silently break
 * it - the only persistent thing a caller may store is `desired`, and the
 * boot must ignore it until the user starts again.
 */
#include "pi_test.h"
#include "proxyinsp/state_machine.h"

static void fresh(pi_state_t *st, pi_state_shell_t *sh, uint32_t now)
{
    *st = PI_STATE_BOOT;
    pi_shell_init(sh, now);
}

static void boot_to_idle(pi_state_t *st, pi_state_shell_t *sh)
{
    fresh(st, sh, 0);
    PI_CHECK(pi_shell_event(st, sh, PI_EV_BOOT_DONE, 100, NULL));
    PI_CHECK(*st == PI_STATE_IDLE);
}

static void test_boot_is_idle(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(!sh.armed);
    PI_CHECK(!pi_shell_allows_work(st, &sh));
    PI_CHECK(!pi_shell_allows_retest(st));
    PI_CHECK_STR_EQ(pi_state_name(st), "IDLE");
}

static void test_boot_event_only_from_boot(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(!pi_shell_event(&st, &sh, PI_EV_BOOT_DONE, 200, NULL));
    PI_CHECK(st == PI_STATE_IDLE);
}

static void test_power_loss_while_running_never_resumes(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_START, 1000, NULL));
    PI_CHECK(st == PI_STATE_RUNNING);
    PI_CHECK(pi_shell_allows_work(st, &sh));
    PI_CHECK(pi_shell_allows_retest(st));

    /* Power cut. A new "boot" is a fresh shell: nothing is restored. */
    fresh(&st, &sh, 0);
    PI_CHECK(!sh.armed);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_BOOT_DONE, 100, NULL));
    PI_CHECK(st == PI_STATE_IDLE);
    PI_CHECK(!pi_shell_allows_work(st, &sh));
    PI_CHECK(!pi_shell_allows_retest(st));
}

static void test_power_loss_during_pausing(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    pi_shell_event(&st, &sh, PI_EV_START, 1000, NULL);
    pi_shell_event(&st, &sh, PI_EV_STOP, 2000, NULL);
    PI_CHECK(st == PI_STATE_PAUSING);

    fresh(&st, &sh, 0);
    pi_shell_event(&st, &sh, PI_EV_BOOT_DONE, 100, NULL);
    PI_CHECK(st == PI_STATE_IDLE);
    PI_CHECK(!sh.armed);
}

static void test_start_stop_drain_cycle(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    pi_state_t t;
    boot_to_idle(&st, &sh);

    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_START, 1000, &t));
    PI_CHECK(t == PI_STATE_RUNNING);
    PI_CHECK(sh.armed);

    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_STOP, 5000, &t));
    PI_CHECK(t == PI_STATE_PAUSING);
    PI_CHECK(sh.stop_requested_ms == 5000);
    /* No new work is handed out while winding down. */
    PI_CHECK(!pi_shell_allows_work(st, &sh));

    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_DRAINED, 5200, &t));
    PI_CHECK(t == PI_STATE_STOPPED);
    PI_CHECK(!sh.armed);
    PI_CHECK(sh.drain_saved);
    PI_CHECK(!pi_shell_allows_work(st, &sh));

    /* Restart from STOPPED works and disarms again on stop. */
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_START, 9000, NULL));
    PI_CHECK(st == PI_STATE_RUNNING);
    PI_CHECK(sh.armed);
}

static void test_stop_ignored_when_idle(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(!pi_shell_event(&st, &sh, PI_EV_STOP, 1000, NULL));
    PI_CHECK(st == PI_STATE_IDLE);
}

static void test_idle_rejects_start_duplicate_and_drain(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(!pi_shell_event(&st, &sh, PI_EV_DRAINED, 1000, NULL));
    PI_CHECK(st == PI_STATE_IDLE);
    pi_shell_event(&st, &sh, PI_EV_START, 1000, NULL);
    PI_CHECK(!pi_shell_event(&st, &sh, PI_EV_START, 1000, NULL));
}

static void test_drain_timeout_forces_stop(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    pi_shell_event(&st, &sh, PI_EV_START, 1000, NULL);
    pi_shell_event(&st, &sh, PI_EV_STOP, 2000, NULL);

    PI_CHECK(!pi_shell_stop_timed_out(&sh, 2000 + PI_STOP_DRAIN_TIMEOUT_MS - 1));
    PI_CHECK(pi_shell_remaining_stop_ms(&sh, 2000) == PI_STOP_DRAIN_TIMEOUT_MS);
    pi_shell_tick(&st, &sh, 2000 + PI_STOP_DRAIN_TIMEOUT_MS - 1);
    PI_CHECK(st == PI_STATE_PAUSING);
    pi_shell_tick(&st, &sh, 2000 + PI_STOP_DRAIN_TIMEOUT_MS);
    PI_CHECK(st == PI_STATE_STOPPED);
}

static void test_sync_round_trip(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    PI_CHECK(!pi_shell_event(&st, &sh, PI_EV_SYNC_BEGIN, 100, NULL));
    pi_shell_event(&st, &sh, PI_EV_START, 200, NULL);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_SYNC_BEGIN, 300, NULL));
    PI_CHECK(st == PI_STATE_SYNCING);
    PI_CHECK(!pi_shell_allows_work(st, &sh));
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_SYNC_DONE, 400, NULL));
    PI_CHECK(st == PI_STATE_RUNNING);
}

static void test_stop_during_sync_wins(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    pi_shell_event(&st, &sh, PI_EV_START, 200, NULL);
    pi_shell_event(&st, &sh, PI_EV_SYNC_BEGIN, 300, NULL);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_STOP, 400, NULL));
    PI_CHECK(st == PI_STATE_PAUSING);
    /* finish the sync, then drain: never RUNNING in between. */
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_SYNC_DONE, 500, NULL));
    PI_CHECK(st == PI_STATE_STOPPED);
}

static void test_source_exhausted(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    pi_shell_event(&st, &sh, PI_EV_START, 200, NULL);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_DONE, 300, NULL));
    PI_CHECK(st == PI_STATE_READY);
    /* READY is still armed work; retest loop is owned by RUNNING only. */
    PI_CHECK(pi_shell_allows_work(st, &sh));
    PI_CHECK(!pi_shell_allows_retest(st));
}

static void test_error_recovery_never_autoruns(void)
{
    pi_state_t st;
    pi_state_shell_t sh;
    boot_to_idle(&st, &sh);
    pi_shell_event(&st, &sh, PI_EV_START, 200, NULL);
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_ERROR, 300, NULL));
    PI_CHECK(st == PI_STATE_ERROR);
    PI_CHECK(!pi_shell_allows_work(st, &sh));
    PI_CHECK(pi_shell_event(&st, &sh, PI_EV_RECOVER, 400, NULL));
    PI_CHECK(st == PI_STATE_IDLE);
    PI_CHECK(!sh.armed);
    PI_CHECK(!pi_shell_allows_work(st, &sh));
}

static void test_work_never_allowed_without_arming(void)
{
    /* Defensive: even if a caller forces RUNNING, arming is the real gate. */
    pi_state_shell_t sh;
    pi_shell_init(&sh, 0);
    PI_CHECK(!sh.armed);
    PI_CHECK(!pi_shell_allows_work(PI_STATE_RUNNING, &sh));
    PI_CHECK(!pi_shell_allows_work(PI_STATE_RUNNING, NULL));
}

int main(void)
{
    test_boot_is_idle();
    test_boot_event_only_from_boot();
    test_power_loss_while_running_never_resumes();
    test_power_loss_during_pausing();
    test_start_stop_drain_cycle();
    test_stop_ignored_when_idle();
    test_idle_rejects_start_duplicate_and_drain();
    test_drain_timeout_forces_stop();
    test_sync_round_trip();
    test_stop_during_sync_wins();
    test_source_exhausted();
    test_error_recovery_never_autoruns();
    test_work_never_allowed_without_arming();
    return pi_test_summary("state_machine");
}
