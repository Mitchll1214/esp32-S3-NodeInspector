#include "ni_state.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

static const char *TAG = "ni_state";

#define NI_EVENT_QUEUE_LEN 16
#define NI_HISTORY_LEN 12

typedef struct {
    ni_event_t ev;
    uint32_t at_ms;
} ni_event_msg_t;

static QueueHandle_t s_queue;
static TaskHandle_t s_task;
/* Guarded by the queue: only runner_task writes, snapshot readers copy. */
static ni_state_t s_state = NI_STATE_BOOT;
static ni_state_shell_t s_shell;
static uint32_t s_since_ms;
static uint32_t s_cycles;
static portMUX_TYPE s_snap_mux = portMUX_INITIALIZER_UNLOCKED;

/* Ring of recent transitions: "<t>ms <from>-><to> <reason>". The queue task
 * (one writer) and the web handler (reader) run on different cores, so the
 * index pair is guarded by a lock rather than left as a benign race. */
static char s_history[NI_HISTORY_LEN][72];
static int s_history_head;
static int s_history_count;
static portMUX_TYPE s_history_mux = portMUX_INITIALIZER_UNLOCKED;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* Chinese spellings for the state-history lines only. The API's machine
 * fields (state, sched status) stay in their stable ASCII form so the UI, the
 * cloud and the tests keep talking the same vocabulary; this is display text,
 * which the operator reads in the overview's 状态变化 panel. */
static const char *state_cn(ni_state_t s)
{
    switch (s) {
    case NI_STATE_BOOT: return "启动";
    case NI_STATE_IDLE: return "空闲";
    case NI_STATE_READY: return "就绪";
    case NI_STATE_RUNNING: return "运行中";
    case NI_STATE_PAUSING: return "暂停中";
    case NI_STATE_RUN: return "运行";
    case NI_STATE_STOPPED: return "已停止";
    case NI_STATE_SYNCING: return "同步中";
    case NI_STATE_ERROR: return "错误";
    default: return "未知";
    }
}

/* The shell stores one of a fixed set of English phrases in last_reason; a
 * machine phrase shown verbatim made the panel read half-English. Unknown
 * phrases pass through unchanged so a new one is never silently dropped. */
static const char *reason_cn(const char *r)
{
    if (r == NULL || r[0] == '\0') {
        return "";
    }
    if (strcmp(r, "boot") == 0) return "启动";
    if (strcmp(r, "boot complete -> idle") == 0) return "启动完成";
    if (strcmp(r, "user start") == 0) return "用户启动";
    if (strcmp(r, "user stop") == 0) return "用户停止";
    if (strcmp(r, "stop during sync") == 0) return "同步中收到停止";
    if (strcmp(r, "drained") == 0) return "已排空";
    if (strcmp(r, "sync begin") == 0) return "开始同步";
    if (strcmp(r, "sync done -> running") == 0) return "同步完成";
    if (strcmp(r, "sync done -> stopped") == 0) return "同步完成并停止";
    if (strcmp(r, "source exhausted") == 0) return "数据源已处理完";
    if (strcmp(r, "error") == 0) return "发生错误";
    if (strcmp(r, "recover -> idle") == 0) return "错误恢复";
    if (strcmp(r, "reset") == 0) return "复位";
    return r;
}

static void history_add(ni_state_t from, ni_state_t to, const char *reason, uint32_t at)
{
    /* Format into a local line first: the reader may be copying the slot. */
    char line[sizeof(s_history[0])];
    snprintf(line, sizeof(line), "%u 秒 %s → %s %s", (unsigned)at,
             state_cn(from), state_cn(to), reason_cn(reason));
    taskENTER_CRITICAL(&s_history_mux);
    memcpy(s_history[s_history_head], line, sizeof(line));
    s_history_head = (s_history_head + 1) % NI_HISTORY_LEN;
    if (s_history_count < NI_HISTORY_LEN) {
        s_history_count++;
    }
    taskEXIT_CRITICAL(&s_history_mux);
}

static void apply_event(const ni_event_msg_t *m)
{
    const ni_state_t from = s_state;
    ni_state_t to = from;
    if (ni_shell_event(&s_state, &s_shell, m->ev, m->at_ms, &to)) {
        s_since_ms = m->at_ms;
        if (to != from) {
            history_add(from, to, s_shell.last_reason, m->at_ms);
            ESP_LOGI(TAG, "state %s -> %s (%s)", ni_state_name(from),
                     ni_state_name(to), s_shell.last_reason);
        }
        if (to == NI_STATE_RUNNING || to == NI_STATE_READY) {
            taskENTER_CRITICAL(&s_snap_mux);
            s_cycles++;
            taskEXIT_CRITICAL(&s_snap_mux);
        }
    }
}

static void runner_task(void *arg)
{
    (void)arg;
    ni_event_msg_t msg;
    for (;;) {
        if (xQueueReceive(s_queue, &msg, pdMS_TO_TICKS(100)) != pdTRUE) {
            /* Periodic safety net: a drain that never reports finishes on its
             * own so a wedged connection cannot hold PAUSING forever. */
            ni_state_t before = s_state;
            const uint32_t t = now_ms();
            ni_shell_tick(&s_state, &s_shell, t);
            if (s_state != before) {
                s_since_ms = t;
                history_add(before, s_state, s_shell.last_reason, t);
                ESP_LOGI(TAG, "state %s -> %s (drain timeout)", ni_state_name(before),
                         ni_state_name(s_state));
            }
            continue;
        }
        apply_event(&msg);
    }
}

bool ni_state_start(void)
{
    if (s_queue != NULL) {
        return true;
    }
    s_queue = xQueueCreate(NI_EVENT_QUEUE_LEN, sizeof(ni_event_msg_t));
    if (s_queue == NULL) {
        return false;
    }
    const uint32_t t = now_ms();
    s_state = NI_STATE_BOOT;
    ni_shell_init(&s_shell, t);
    s_since_ms = t;
    if (xTaskCreate(runner_task, "ni_state", 3072, NULL, 5, &s_task) != pdPASS) {
        return false;
    }
    return true;
}

bool ni_state_post(ni_event_t ev)
{
    if (s_queue == NULL) {
        return false;
    }
    ni_event_msg_t msg = {.ev = ev, .at_ms = now_ms()};
    return xQueueSend(s_queue, &msg, 0) == pdTRUE;
}

bool ni_state_post_wait(ni_event_t ev, uint32_t timeout_ms)
{
    if (!ni_state_post(ev)) {
        return false;
    }
    /* Poll the armed flag: the runner is the only writer, so a true read means
     * the event was applied rather than merely queued. */
    const TickType_t step = pdMS_TO_TICKS(10);
    uint32_t waited = 0;
    for (;;) {
        ni_state_snapshot_t snap;
        ni_state_snapshot(&snap);
        if (snap.shell.armed == (ev == NI_EV_START)) {
            return true;
        }
        if (waited >= timeout_ms) {
            return false;
        }
        vTaskDelay(step);
        waited += 10;
    }
}

void ni_state_snapshot(ni_state_snapshot_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    /* Copy the shell in one shot: the runner task may be applying an event on
     * the other core while the web handler reads here. */
    taskENTER_CRITICAL(&s_snap_mux);
    out->state = s_state;
    out->shell = s_shell;
    out->since_ms = s_since_ms;
    out->transitions = s_shell.transitions;
    out->cycles = s_cycles;
    taskEXIT_CRITICAL(&s_snap_mux);
}

const char *ni_state_current_name(void)
{
    return ni_state_name(s_state);
}

int ni_state_history(char *out, int out_cap)
{
    if (out == NULL || out_cap <= 0) {
        return 0;
    }
    int used = 0;
    out[0] = '\0';
    for (int i = 0; i < s_history_count; i++) {
        int idx = (s_history_head - s_history_count + i + NI_HISTORY_LEN) %
                  NI_HISTORY_LEN;
        int n = snprintf(out + used, (size_t)(out_cap - used), "%s%s",
                         i ? "\n" : "", s_history[idx]);
        if (n < 0 || n >= out_cap - used) {
            break;
        }
        used += n;
    }
    return used;
}
