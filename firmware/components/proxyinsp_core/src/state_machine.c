#include "proxyinsp/state_machine.h"

#include <stdio.h>
#include <string.h>

static void set_reason(pi_state_shell_t *sh, const char *why)
{
    if (sh == NULL) {
        return;
    }
    snprintf(sh->last_reason, sizeof(sh->last_reason), "%s", why ? why : "");
}

const char *pi_state_name(pi_state_t s)
{
    switch (s) {
    case PI_STATE_BOOT: return "BOOT";
    case PI_STATE_IDLE: return "IDLE";
    case PI_STATE_READY: return "READY";
    case PI_STATE_RUNNING: return "RUNNING";
    case PI_STATE_PAUSING: return "PAUSING";
    case PI_STATE_RUN: return "RUN";
    case PI_STATE_STOPPED: return "STOPPED";
    case PI_STATE_SYNCING: return "SYNCING";
    case PI_STATE_ERROR: return "ERROR";
    default: return "?";
    }
}

void pi_shell_init(pi_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL) {
        return;
    }
    memset(sh, 0, sizeof(*sh));
    /* A fresh boot never resumes running work: IDLE is entered from BOOT and
     * `armed` is false until the user calls PI_EV_START. */
    sh->armed = false;
    sh->drain_saved = false;
    sh->error_recoverable = true;
    sh->stop_requested_ms = 0;
    sh->boot_ms = now_ms;
    sh->transitions = 0;
    set_reason(sh, "boot");
}

static bool take(pi_state_shell_t *sh, pi_state_t *t, pi_state_t to, const char *why)
{
    if (sh) {
        sh->transitions++;
        set_reason(sh, why);
    }
    if (t) {
        *t = to;
    }
    return true;
}

bool pi_shell_event(pi_state_t *st, pi_state_shell_t *sh, pi_event_t ev,
                    uint32_t now_ms, pi_state_t *t)
{
    if (st == NULL) {
        return false;
    }
    if (t) {
        *t = *st;
    }
    const pi_state_t s = *st;

    switch (ev) {
    case PI_EV_BOOT_DONE:
        if (s != PI_STATE_BOOT) {
            return false;
        }
        /* Even a warm restart (watchdog / panic) lands here and becomes IDLE. */
        *st = PI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
            sh->drain_saved = false;
            sh->error_recoverable = true;
            sh->stop_requested_ms = 0;
        }
        return take(sh, t, PI_STATE_IDLE, "boot complete -> idle");

    case PI_EV_START:
        if (s != PI_STATE_IDLE && s != PI_STATE_STOPPED && s != PI_STATE_READY &&
            s != PI_STATE_ERROR) {
            return false;
        }
        if (sh) {
            sh->armed = true;
            sh->stop_requested_ms = 0;
            sh->error_recoverable = true;
        }
        *st = PI_STATE_RUNNING;
        return take(sh, t, PI_STATE_RUNNING, "user start");

    case PI_EV_STOP:
        if (s != PI_STATE_RUNNING && s != PI_STATE_READY && s != PI_STATE_SYNCING) {
            return false;
        }
        if (sh) {
            /* A stop request always disarms this boot: nothing may resume on
             * its own after it, even if it arrived while a sync was running. */
            sh->armed = false;
            if (s != PI_STATE_SYNCING) {
                sh->stop_requested_ms = now_ms;
                sh->drain_saved = false;
                *st = PI_STATE_PAUSING;
                return take(sh, t, PI_STATE_PAUSING, "user stop");
            }
            /* The sync is still in flight: remember the stop and let
             * PI_EV_SYNC_DONE land in STOPPED instead of RUNNING. Keep the
             * request timestamp so the drain-timeout safety net still applies:
             * if SYNC_DONE never arrives (crashed/stuck sync task), the shell
             * tick must be able to push PAUSING to STOPPED by itself. */
            sh->stop_pending = true;
            sh->stop_requested_ms = now_ms;
        }
        *st = PI_STATE_PAUSING;
        return take(sh, t, PI_STATE_PAUSING, "stop during sync");

    case PI_EV_DRAINED:
        if (s != PI_STATE_PAUSING) {
            return false;
        }
        if (sh) {
            sh->armed = false;
            sh->drain_saved = true;
            sh->stop_requested_ms = 0;
        }
        *st = PI_STATE_STOPPED;
        return take(sh, t, PI_STATE_STOPPED, "drained");

    case PI_EV_SYNC_BEGIN:
        if (s != PI_STATE_RUNNING && s != PI_STATE_READY) {
            return false;
        }
        *st = PI_STATE_SYNCING;
        return take(sh, t, PI_STATE_SYNCING, "sync begin");

    case PI_EV_SYNC_DONE:
        if (s != PI_STATE_SYNCING) {
            if (s == PI_STATE_PAUSING && sh != NULL && sh->stop_pending) {
                sh->stop_pending = false;
                sh->armed = false;
                sh->drain_saved = true;
                *st = PI_STATE_STOPPED;
                return take(sh, t, PI_STATE_STOPPED, "sync done -> stopped");
            }
            return false;
        }
        *st = PI_STATE_RUNNING;
        return take(sh, t, PI_STATE_RUNNING, "sync done -> running");

    case PI_EV_DONE:
        if (s != PI_STATE_RUNNING) {
            return false;
        }
        *st = PI_STATE_READY;
        return take(sh, t, PI_STATE_READY, "source exhausted");

    case PI_EV_ERROR:
        if (s == PI_STATE_BOOT) {
            return false;
        }
        *st = PI_STATE_ERROR;
        return take(sh, t, PI_STATE_ERROR, "error");

    case PI_EV_RECOVER:
        if (s != PI_STATE_ERROR) {
            return false;
        }
        /* Back to IDLE without arming: the user must start again. Timers and
         * cached progress are kept; nothing resumes on its own. */
        *st = PI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
        }
        return take(sh, t, PI_STATE_IDLE, "recover -> idle");

    case PI_EV_RESET:
        *st = PI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
            sh->drain_saved = false;
            sh->stop_requested_ms = 0;
        }
        return take(sh, t, PI_STATE_IDLE, "reset");

    default:
        return false;
    }
}

bool pi_shell_stop_timed_out(const pi_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL) {
        return false;
    }
    if (sh->stop_requested_ms == 0) {
        return false;
    }
    return (uint32_t)(now_ms - sh->stop_requested_ms) >= PI_STOP_DRAIN_TIMEOUT_MS;
}

uint32_t pi_shell_remaining_stop_ms(const pi_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL || sh->stop_requested_ms == 0) {
        return 0;
    }
    const uint32_t elapsed = (uint32_t)(now_ms - sh->stop_requested_ms);
    return elapsed >= PI_STOP_DRAIN_TIMEOUT_MS ? 0 : PI_STOP_DRAIN_TIMEOUT_MS - elapsed;
}

void pi_shell_tick(pi_state_t *st, pi_state_shell_t *sh, uint32_t now_ms)
{
    if (st == NULL || sh == NULL) {
        return;
    }
    if (*st == PI_STATE_PAUSING && pi_shell_stop_timed_out(sh, now_ms)) {
        pi_shell_event(st, sh, PI_EV_DRAINED, now_ms, NULL);
    }
}

bool pi_shell_allows_work(pi_state_t st, const pi_state_shell_t *sh)
{
    if (sh == NULL || !sh->armed) {
        return false;
    }
    return st == PI_STATE_RUNNING || st == PI_STATE_READY;
}

bool pi_shell_allows_retest(pi_state_t st)
{
    return st == PI_STATE_RUNNING;
}
