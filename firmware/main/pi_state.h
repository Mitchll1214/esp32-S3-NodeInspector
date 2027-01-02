/*
 * ProxyInspector — state-machine runner (stage 1).
 *
 * Single writer of the device state. Other tasks and the web server only post
 * events; the runner task drains the event queue and applies them through the
 * pure-C state machine in proxyinsp_core. That keeps the global state coherent
 * and makes the boot contract easy to audit: nothing is armed until a START
 * event arrives, so a power cycle can never resume work.
 */
#ifndef PI_STATE_H
#define PI_STATE_H

#include <stdbool.h>
#include <stdint.h>

#include "proxyinsp/state_machine.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pi_state_t state;
    pi_state_shell_t shell;
    uint32_t since_ms;
    uint32_t transitions;
    /* counters surfaced through /api/state */
    uint32_t cycles;
    uint32_t events_dropped;
    /* 一次「开始运行」= 一个 run_id。激活（armed 由 false 变 true）时递增，
     * checker 与 fetch 都用它判断"本轮"是否已经换人：新一轮开始时各自清掉
     * 上一轮的「已检 / 已拉」标记，否则第二次开始运行会被上一轮的记录当成
     * 全部做完而立刻自动停止。 */
    uint32_t run_id;
    /* Wall time the device actually spent detecting: the sum of every armed
     * (RUNNING/PAUSING/SYNCING) stretch, persisted across reboots. This is not
     * power-on time — a board that boots at 09:00 and starts at 15:00 has zero
     * until the operator arms a run. */
    uint64_t run_ms_total;
} pi_state_snapshot_t;

/* Create the runner task. Requires the default event loop/FreeRTOS. */
bool pi_state_start(void);

/* Post an event; returns false when the queue is full (never blocks). */
bool pi_state_post(pi_event_t ev);

/* Post an event and wait up to `timeout_ms` for the RUNNING state to observe it.
 * Used by the web UI so "start" is reported only after the runner actually
 * armed this boot (avoids a misleading OK when the queue was full). */
bool pi_state_post_wait(pi_event_t ev, uint32_t timeout_ms);

/* Consistent copy for the web UI / logging. */
void pi_state_snapshot(pi_state_snapshot_t *out);

const char *pi_state_current_name(void);

/* Recent transition reasons (bounded ring, oldest first). */
int pi_state_history(char *out, int out_cap);

/* Drop the transition ring ("清空" on the overview's 状态变化 panel: the panel
 * shows the checker log and these transitions together, so clearing one
 * without the other leaves lines on screen). */
void pi_state_history_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* PI_STATE_H */
