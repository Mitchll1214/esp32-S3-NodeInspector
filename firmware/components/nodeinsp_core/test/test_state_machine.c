/* Power-loss and life-cycle contracts for the system state machine.
 *
 * The firmware requirement is blunt: after any power-up the device is IDLE and
 * performs no collection or checking, whatever it was doing when power was
 * lost. These tests encode that contract so a refactor cannot silently break
 * it - the only persistent thing a caller may store is `desired`, and the
 * boot must ignore it until the user starts again.
 */
#include "ni_test.h"
#include "nodeinsp/state_machine.h"

static void fresh(ni_state_t *st, ni_state_shell_t *sh, uint32_t now)
{
    *st = NI_STATE_BOOT;
    ni_shell_init(sh, now);
}

static void boot_to_idle(ni_state_t *st, ni_state_shell_t *sh)
{
    fresh(st, sh, 0);
    NI_CHECK(ni_shell_event(st, sh, NI_EV_BOOT_DONE, 100, NULL));
    NI_CHECK(*st == NI_STATE_IDLE);
}

static void test_boot_is_idle(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(!sh.armed);
    NI_CHECK(!ni_shell_allows_work(st, &sh));
    NI_CHECK(!ni_shell_allows_retest(st));
    NI_CHECK_STR_EQ(ni_state_name(st), "IDLE");
}

static void test_boot_event_only_from_boot(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(!ni_shell_event(&st, &sh, NI_EV_BOOT_DONE, 200, NULL));
    NI_CHECK(st == NI_STATE_IDLE);
}

static void test_power_loss_while_running_never_resumes(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_START, 1000, NULL));
    NI_CHECK(st == NI_STATE_RUNNING);
    NI_CHECK(ni_shell_allows_work(st, &sh));
    NI_CHECK(ni_shell_allows_retest(st));

    /* Power cut. A new "boot" is a fresh shell: nothing is restored. */
    fresh(&st, &sh, 0);
    NI_CHECK(!sh.armed);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_BOOT_DONE, 100, NULL));
    NI_CHECK(st == NI_STATE_IDLE);
    NI_CHECK(!ni_shell_allows_work(st, &sh));
    NI_CHECK(!ni_shell_allows_retest(st));
}

static void test_power_loss_during_pausing(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    ni_shell_event(&st, &sh, NI_EV_START, 1000, NULL);
    ni_shell_event(&st, &sh, NI_EV_STOP, 2000, NULL);
    NI_CHECK(st == NI_STATE_PAUSING);

    fresh(&st, &sh, 0);
    ni_shell_event(&st, &sh, NI_EV_BOOT_DONE, 100, NULL);
    NI_CHECK(st == NI_STATE_IDLE);
    NI_CHECK(!sh.armed);
}

static void test_start_stop_drain_cycle(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    ni_state_t t;
    boot_to_idle(&st, &sh);

    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_START, 1000, &t));
    NI_CHECK(t == NI_STATE_RUNNING);
    NI_CHECK(sh.armed);

    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_STOP, 5000, &t));
    NI_CHECK(t == NI_STATE_PAUSING);
    NI_CHECK(sh.stop_requested_ms == 5000);
    /* No new work is handed out while winding down. */
    NI_CHECK(!ni_shell_allows_work(st, &sh));

    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_DRAINED, 5200, &t));
    NI_CHECK(t == NI_STATE_STOPPED);
    NI_CHECK(!sh.armed);
    NI_CHECK(sh.drain_saved);
    NI_CHECK(!ni_shell_allows_work(st, &sh));

    /* Restart from STOPPED works and disarms again on stop. */
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_START, 9000, NULL));
    NI_CHECK(st == NI_STATE_RUNNING);
    NI_CHECK(sh.armed);
}

static void test_stop_ignored_when_idle(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(!ni_shell_event(&st, &sh, NI_EV_STOP, 1000, NULL));
    NI_CHECK(st == NI_STATE_IDLE);
}

static void test_idle_rejects_start_duplicate_and_drain(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(!ni_shell_event(&st, &sh, NI_EV_DRAINED, 1000, NULL));
    NI_CHECK(st == NI_STATE_IDLE);
    ni_shell_event(&st, &sh, NI_EV_START, 1000, NULL);
    NI_CHECK(!ni_shell_event(&st, &sh, NI_EV_START, 1000, NULL));
}

static void test_drain_timeout_forces_stop(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    ni_shell_event(&st, &sh, NI_EV_START, 1000, NULL);
    ni_shell_event(&st, &sh, NI_EV_STOP, 2000, NULL);

    NI_CHECK(!ni_shell_stop_timed_out(&sh, 2000 + NI_STOP_DRAIN_TIMEOUT_MS - 1));
    NI_CHECK(ni_shell_remaining_stop_ms(&sh, 2000) == NI_STOP_DRAIN_TIMEOUT_MS);
    ni_shell_tick(&st, &sh, 2000 + NI_STOP_DRAIN_TIMEOUT_MS - 1);
    NI_CHECK(st == NI_STATE_PAUSING);
    ni_shell_tick(&st, &sh, 2000 + NI_STOP_DRAIN_TIMEOUT_MS);
    NI_CHECK(st == NI_STATE_STOPPED);
}

static void test_sync_round_trip(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    NI_CHECK(!ni_shell_event(&st, &sh, NI_EV_SYNC_BEGIN, 100, NULL));
    ni_shell_event(&st, &sh, NI_EV_START, 200, NULL);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_SYNC_BEGIN, 300, NULL));
    NI_CHECK(st == NI_STATE_SYNCING);
    NI_CHECK(!ni_shell_allows_work(st, &sh));
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_SYNC_DONE, 400, NULL));
    NI_CHECK(st == NI_STATE_RUNNING);
}

static void test_stop_during_sync_wins(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    ni_shell_event(&st, &sh, NI_EV_START, 200, NULL);
    ni_shell_event(&st, &sh, NI_EV_SYNC_BEGIN, 300, NULL);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_STOP, 400, NULL));
    NI_CHECK(st == NI_STATE_PAUSING);
    /* finish the sync, then drain: never RUNNING in between. */
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_SYNC_DONE, 500, NULL));
    NI_CHECK(st == NI_STATE_STOPPED);
}

static void test_source_exhausted(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    ni_shell_event(&st, &sh, NI_EV_START, 200, NULL);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_DONE, 300, NULL));
    NI_CHECK(st == NI_STATE_READY);
    /* READY is still armed work; retest loop is owned by RUNNING only. */
    NI_CHECK(ni_shell_allows_work(st, &sh));
    NI_CHECK(!ni_shell_allows_retest(st));
}

static void test_error_recovery_never_autoruns(void)
{
    ni_state_t st;
    ni_state_shell_t sh;
    boot_to_idle(&st, &sh);
    ni_shell_event(&st, &sh, NI_EV_START, 200, NULL);
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_ERROR, 300, NULL));
    NI_CHECK(st == NI_STATE_ERROR);
    NI_CHECK(!ni_shell_allows_work(st, &sh));
    NI_CHECK(ni_shell_event(&st, &sh, NI_EV_RECOVER, 400, NULL));
    NI_CHECK(st == NI_STATE_IDLE);
    NI_CHECK(!sh.armed);
    NI_CHECK(!ni_shell_allows_work(st, &sh));
}

static void test_work_never_allowed_without_arming(void)
{
    /* Defensive: even if a caller forces RUNNING, arming is the real gate. */
    ni_state_shell_t sh;
    ni_shell_init(&sh, 0);
    NI_CHECK(!sh.armed);
    NI_CHECK(!ni_shell_allows_work(NI_STATE_RUNNING, &sh));
    NI_CHECK(!ni_shell_allows_work(NI_STATE_RUNNING, NULL));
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
    return ni_test_summary("state_machine");
}
