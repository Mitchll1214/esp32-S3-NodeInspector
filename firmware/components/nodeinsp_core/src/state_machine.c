#include "nodeinsp/state_machine.h"

#include <stdio.h>
#include <string.h>

static void set_reason(ni_state_shell_t *sh, const char *why)
{
    if (sh == NULL) {
        return;
    }
    snprintf(sh->last_reason, sizeof(sh->last_reason), "%s", why ? why : "");
}

const char *ni_state_name(ni_state_t s)
{
    switch (s) {
    case NI_STATE_BOOT: return "BOOT";
    case NI_STATE_IDLE: return "IDLE";
    case NI_STATE_READY: return "READY";
    case NI_STATE_RUNNING: return "RUNNING";
    case NI_STATE_PAUSING: return "PAUSING";
    case NI_STATE_RUN: return "RUN";
    case NI_STATE_STOPPED: return "STOPPED";
    case NI_STATE_SYNCING: return "SYNCING";
    case NI_STATE_ERROR: return "ERROR";
    default: return "?";
    }
}

void ni_shell_init(ni_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL) {
        return;
    }
    memset(sh, 0, sizeof(*sh));
    /* A fresh boot never resumes running work: IDLE is entered from BOOT and
     * `armed` is false until the user calls NI_EV_START. */
    sh->armed = false;
    sh->drain_saved = false;
    sh->error_recoverable = true;
    sh->stop_requested_ms = 0;
    sh->boot_ms = now_ms;
    sh->transitions = 0;
    set_reason(sh, "boot");
}

static bool take(ni_state_shell_t *sh, ni_state_t *t, ni_state_t to, const char *why)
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

bool ni_shell_event(ni_state_t *st, ni_state_shell_t *sh, ni_event_t ev,
                    uint32_t now_ms, ni_state_t *t)
{
    if (st == NULL) {
        return false;
    }
    if (t) {
        *t = *st;
    }
    const ni_state_t s = *st;

    switch (ev) {
    case NI_EV_BOOT_DONE:
        if (s != NI_STATE_BOOT) {
            return false;
        }
        /* Even a warm restart (watchdog / panic) lands here and becomes IDLE. */
        *st = NI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
            sh->drain_saved = false;
            sh->error_recoverable = true;
            sh->stop_requested_ms = 0;
        }
        return take(sh, t, NI_STATE_IDLE, "boot complete -> idle");

    case NI_EV_START:
        if (s != NI_STATE_IDLE && s != NI_STATE_STOPPED && s != NI_STATE_READY &&
            s != NI_STATE_ERROR) {
            return false;
        }
        if (sh) {
            sh->armed = true;
            sh->stop_requested_ms = 0;
            sh->error_recoverable = true;
        }
        *st = NI_STATE_RUNNING;
        return take(sh, t, NI_STATE_RUNNING, "user start");

    case NI_EV_STOP:
        if (s != NI_STATE_RUNNING && s != NI_STATE_READY && s != NI_STATE_SYNCING) {
            return false;
        }
        if (sh) {
            /* A stop request always disarms this boot: nothing may resume on
             * its own after it, even if it arrived while a sync was running. */
            sh->armed = false;
            if (s != NI_STATE_SYNCING) {
                sh->stop_requested_ms = now_ms;
                sh->drain_saved = false;
                *st = NI_STATE_PAUSING;
                return take(sh, t, NI_STATE_PAUSING, "user stop");
            }
            /* The sync is still in flight: remember the stop and let
             * NI_EV_SYNC_DONE land in STOPPED instead of RUNNING. Keep the
             * request timestamp so the drain-timeout safety net still applies:
             * if SYNC_DONE never arrives (crashed/stuck sync task), the shell
             * tick must be able to push PAUSING to STOPPED by itself. */
            sh->stop_pending = true;
            sh->stop_requested_ms = now_ms;
        }
        *st = NI_STATE_PAUSING;
        return take(sh, t, NI_STATE_PAUSING, "stop during sync");

    case NI_EV_DRAINED:
        if (s != NI_STATE_PAUSING) {
            return false;
        }
        if (sh) {
            sh->armed = false;
            sh->drain_saved = true;
            sh->stop_requested_ms = 0;
        }
        *st = NI_STATE_STOPPED;
        return take(sh, t, NI_STATE_STOPPED, "drained");

    case NI_EV_SYNC_BEGIN:
        if (s != NI_STATE_RUNNING && s != NI_STATE_READY) {
            return false;
        }
        *st = NI_STATE_SYNCING;
        return take(sh, t, NI_STATE_SYNCING, "sync begin");

    case NI_EV_SYNC_DONE:
        if (s != NI_STATE_SYNCING) {
            if (s == NI_STATE_PAUSING && sh != NULL && sh->stop_pending) {
                sh->stop_pending = false;
                sh->armed = false;
                sh->drain_saved = true;
                *st = NI_STATE_STOPPED;
                return take(sh, t, NI_STATE_STOPPED, "sync done -> stopped");
            }
            return false;
        }
        *st = NI_STATE_RUNNING;
        return take(sh, t, NI_STATE_RUNNING, "sync done -> running");

    case NI_EV_DONE:
        if (s != NI_STATE_RUNNING) {
            return false;
        }
        *st = NI_STATE_READY;
        return take(sh, t, NI_STATE_READY, "source exhausted");

    case NI_EV_ERROR:
        if (s == NI_STATE_BOOT) {
            return false;
        }
        *st = NI_STATE_ERROR;
        return take(sh, t, NI_STATE_ERROR, "error");

    case NI_EV_RECOVER:
        if (s != NI_STATE_ERROR) {
            return false;
        }
        /* Back to IDLE without arming: the user must start again. Timers and
         * cached progress are kept; nothing resumes on its own. */
        *st = NI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
        }
        return take(sh, t, NI_STATE_IDLE, "recover -> idle");

    case NI_EV_RESET:
        *st = NI_STATE_IDLE;
        if (sh) {
            sh->armed = false;
            sh->drain_saved = false;
            sh->stop_requested_ms = 0;
        }
        return take(sh, t, NI_STATE_IDLE, "reset");

    default:
        return false;
    }
}

bool ni_shell_stop_timed_out(const ni_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL) {
        return false;
    }
    if (sh->stop_requested_ms == 0) {
        return false;
    }
    return (uint32_t)(now_ms - sh->stop_requested_ms) >= NI_STOP_DRAIN_TIMEOUT_MS;
}

uint32_t ni_shell_remaining_stop_ms(const ni_state_shell_t *sh, uint32_t now_ms)
{
    if (sh == NULL || sh->stop_requested_ms == 0) {
        return 0;
    }
    const uint32_t elapsed = (uint32_t)(now_ms - sh->stop_requested_ms);
    return elapsed >= NI_STOP_DRAIN_TIMEOUT_MS ? 0 : NI_STOP_DRAIN_TIMEOUT_MS - elapsed;
}

void ni_shell_tick(ni_state_t *st, ni_state_shell_t *sh, uint32_t now_ms)
{
    if (st == NULL || sh == NULL) {
        return;
    }
    if (*st == NI_STATE_PAUSING && ni_shell_stop_timed_out(sh, now_ms)) {
        ni_shell_event(st, sh, NI_EV_DRAINED, now_ms, NULL);
    }
}

bool ni_shell_allows_work(ni_state_t st, const ni_state_shell_t *sh)
{
    if (sh == NULL || !sh->armed) {
        return false;
    }
    return st == NI_STATE_RUNNING || st == NI_STATE_READY;
}

bool ni_shell_allows_retest(ni_state_t st)
{
    return st == NI_STATE_RUNNING;
}
