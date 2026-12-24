/* Pure-C system state machine for the Node Inspector firmware.
 *
 * This component has no ESP-IDF dependency so it can be unit tested on a host.
 *
 * Two independent inputs decide whether work runs:
 *   - desired  : what the user asked for (start / stop)
 *   - armed    : whether this boot is allowed to run
 *
 * `armed` is a boot-scoped flag. After every power-up the device starts IDLE
 * and `armed` is false, so a power loss while RUNNING can never silently resume
 * collection or checks. Only an explicit start request arms the boot.
 */
#ifndef NODEINSP_STATE_MACHINE_H
#define NODEINSP_STATE_MACHINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NI_STATE_BOOT = 0,
    NI_STATE_IDLE,
    NI_STATE_READY,
    NI_STATE_RUNNING,
    NI_STATE_PAUSING,
    NI_STATE_RUN,
    NI_STATE_STOPPED,
    NI_STATE_SYNCING,
    NI_STATE_ERROR,
} ni_state_t;

/* Inputs accepted from tasks and the web server. */
typedef enum {
    NI_EV_BOOT_DONE = 0,      /* hardware/network init finished */
    NI_EV_START,              /* explicit user start: arms this boot */
    NI_EV_STOP,               /* user stop: request safe wind-down */
    NI_EV_DRAINED,            /* current short connection finished, state saved */
    NI_EV_SYNC_BEGIN,
    NI_EV_SYNC_DONE,
    NI_EV_DONE,               /* collection source exhausted while RUNNING */
    NI_EV_ERROR,
    NI_EV_RECOVER,            /* back to IDLE (state kept, timers kept) */
    NI_EV_RESET,              /* pristine IDLE (after user clears), disarms */
} ni_event_t;

typedef struct {
    bool armed;
    bool drain_saved;
    bool error_recoverable;
    bool stop_pending;         /* stop requested while a sync was in flight */
    uint32_t stop_requested_ms;
    uint32_t boot_ms;
    uint32_t transitions;
    char last_reason[48];
} ni_state_shell_t;

#define NI_STOP_DRAIN_TIMEOUT_MS 30000u

const char *ni_state_name(ni_state_t s);

void ni_shell_init(ni_state_shell_t *sh, uint32_t now_ms);

/*
 * Apply one event. `t` is the transition that was taken (or NULL if the event
 * was ignored). Returns true when a transition happened.
 *
 * `now_ms` lets the caller report the time of a stop request so
 * ni_shell_stop_timed_out() can force the PAUSING -> STOPPED step.
 */
bool ni_shell_event(ni_state_t *st, ni_state_shell_t *sh, ni_event_t ev,
                    uint32_t now_ms, ni_state_t *t);

/* Triggers the periodic safety net. */
void ni_shell_tick(ni_state_t *st, ni_state_shell_t *sh, uint32_t now_ms);

/* Wind-down deadline elapsed (or no drain was ever needed). */
bool ni_shell_stop_timed_out(const ni_state_shell_t *sh, uint32_t now_ms);

/* Whether collection / parsing / checks may run right now. */
bool ni_shell_allows_work(ni_state_t st, const ni_state_shell_t *sh);

/* Whether a periodic retest may run right now. */
bool ni_shell_allows_retest(ni_state_t st);

/* Upper bound on task-supervisor decisions: a drain must never block forever. */
uint32_t ni_shell_remaining_stop_ms(const ni_state_shell_t *sh, uint32_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_STATE_MACHINE_H */
