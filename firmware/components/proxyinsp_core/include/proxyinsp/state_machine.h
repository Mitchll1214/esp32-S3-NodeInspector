/* Pure-C system state machine for the ProxyInspector firmware.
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
#ifndef PROXYINSP_STATE_MACHINE_H
#define PROXYINSP_STATE_MACHINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PI_STATE_BOOT = 0,
    PI_STATE_IDLE,
    PI_STATE_READY,
    PI_STATE_RUNNING,
    PI_STATE_PAUSING,
    PI_STATE_RUN,
    PI_STATE_STOPPED,
    PI_STATE_SYNCING,
    PI_STATE_ERROR,
} pi_state_t;

/* Inputs accepted from tasks and the web server. */
typedef enum {
    PI_EV_BOOT_DONE = 0,      /* hardware/network init finished */
    PI_EV_START,              /* explicit user start: arms this boot */
    PI_EV_STOP,               /* user stop: request safe wind-down */
    PI_EV_DRAINED,            /* current short connection finished, state saved */
    PI_EV_SYNC_BEGIN,
    PI_EV_SYNC_DONE,
    PI_EV_DONE,               /* collection source exhausted while RUNNING */
    PI_EV_ERROR,
    PI_EV_RECOVER,            /* back to IDLE (state kept, timers kept) */
    PI_EV_RESET,              /* pristine IDLE (after user clears), disarms */
} pi_event_t;

typedef struct {
    bool armed;
    bool drain_saved;
    bool error_recoverable;
    bool stop_pending;         /* stop requested while a sync was in flight */
    uint32_t stop_requested_ms;
    uint32_t boot_ms;
    uint32_t transitions;
    char last_reason[48];
} pi_state_shell_t;

#define PI_STOP_DRAIN_TIMEOUT_MS 30000u

const char *pi_state_name(pi_state_t s);

void pi_shell_init(pi_state_shell_t *sh, uint32_t now_ms);

/*
 * Apply one event. `t` is the transition that was taken (or NULL if the event
 * was ignored). Returns true when a transition happened.
 *
 * `now_ms` lets the caller report the time of a stop request so
 * pi_shell_stop_timed_out() can force the PAUSING -> STOPPED step.
 */
bool pi_shell_event(pi_state_t *st, pi_state_shell_t *sh, pi_event_t ev,
                    uint32_t now_ms, pi_state_t *t);

/* Triggers the periodic safety net. */
void pi_shell_tick(pi_state_t *st, pi_state_shell_t *sh, uint32_t now_ms);

/* Wind-down deadline elapsed (or no drain was ever needed). */
bool pi_shell_stop_timed_out(const pi_state_shell_t *sh, uint32_t now_ms);

/* Whether collection / parsing / checks may run right now. */
bool pi_shell_allows_work(pi_state_t st, const pi_state_shell_t *sh);

/* Whether a periodic retest may run right now. */
bool pi_shell_allows_retest(pi_state_t st);

/* Upper bound on task-supervisor decisions: a drain must never block forever. */
uint32_t pi_shell_remaining_stop_ms(const pi_state_shell_t *sh, uint32_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_STATE_MACHINE_H */
