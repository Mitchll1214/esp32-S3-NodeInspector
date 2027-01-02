#include "pi_state.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "nvs.h"

static const char *TAG = "pi_state";

#define PI_EVENT_QUEUE_LEN 16
#define PI_HISTORY_LEN 12

typedef struct {
    pi_event_t ev;
    uint32_t at_ms;
} pi_event_msg_t;

static QueueHandle_t s_queue;
static TaskHandle_t s_task;
/* Guarded by the queue: only runner_task writes, snapshot readers copy. */
static pi_state_t s_state = PI_STATE_BOOT;
static pi_state_shell_t s_shell;
static uint32_t s_since_ms;
static uint32_t s_cycles;
/* 一次「开始运行」的编号：armed 由 false 变 true 时递增。checker 和 fetch 都
 * 用 pi_state_snapshot().run_id 判断"本轮"是否换了人，从而在每一次开始运行
 * 时清掉上一轮留下的「已检 / 已拉」标记。只由 runner_task 写。 */
static uint32_t s_run_id;
static portMUX_TYPE s_snap_mux = portMUX_INITIALIZER_UNLOCKED;

/* Ring of recent transitions: "<t>ms <from>-><to> <reason>". The queue task
 * (one writer) and the web handler (reader) run on different cores, so the
 * index pair is guarded by a lock rather than left as a benign race. */
static char s_history[PI_HISTORY_LEN][72];
static int s_history_head;
static int s_history_count;
static portMUX_TYPE s_history_mux = portMUX_INITIALIZER_UNLOCKED;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* ------------------------------------------------------------------------- */
/* accumulated detection run time                                             */
/* ------------------------------------------------------------------------- */

/* "运行时长" used to report esp_timer (power-on) time, so a board that sat
 * powered but idle for a day claimed 24 h of detecting. It now counts only the
 * stretches where the shell is armed, which is what the operator means by
 * "实际运行检测". The value is persisted in its own NVS key so a power cycle
 * does not reset it, and the in-progress stretch is added on top at read time
 * instead of being ticked into flash. */
#define PI_RUN_NS "pxicfg"
#define PI_RUN_KEY "runms"
/* Two writes per run (start, stop) plus the periodic checkpoint below: NVS has
 * finite erase cycles, so the running stretch is flushed at most this often. */
#define PI_RUN_CHECKPOINT_MS 60000u

static uint64_t s_run_ms_base;    /* persisted total, excluding the open stretch */
static uint32_t s_run_seg_start;  /* when the current armed stretch began */
static bool s_run_segment;        /* an armed stretch is open */
static uint32_t s_run_flushed_ms; /* s_run_seg_start at the last checkpoint */
static portMUX_TYPE s_run_mux = portMUX_INITIALIZER_UNLOCKED;

static void run_ms_load(void)
{
    nvs_handle_t h;
    if (nvs_open(PI_RUN_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    /* Stored as two 32-bit halves: nvs_set_u64 exists, but keeping the layout
     * to plain u32 keys means an older build can still open the namespace. */
    uint32_t lo = 0;
    uint32_t hi = 0;
    const esp_err_t e1 = nvs_get_u32(h, PI_RUN_KEY "lo", &lo);
    const esp_err_t e2 = nvs_get_u32(h, PI_RUN_KEY "hi", &hi);
    nvs_close(h);
    if (e1 == ESP_OK && e2 == ESP_OK) {
        s_run_ms_base = ((uint64_t)hi << 32) | lo;
    }
}

static void run_ms_store(void)
{
    uint64_t total;
    taskENTER_CRITICAL(&s_run_mux);
    total = s_run_ms_base;
    if (s_run_segment) {
        total += (uint64_t)(uint32_t)(now_ms() - s_run_seg_start);
    }
    taskEXIT_CRITICAL(&s_run_mux);

    nvs_handle_t h;
    if (nvs_open(PI_RUN_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_set_u32(h, PI_RUN_KEY "lo", (uint32_t)(total & 0xFFFFFFFFu));
    nvs_set_u32(h, PI_RUN_KEY "hi", (uint32_t)(total >> 32));
    nvs_commit(h);
    nvs_close(h);
}

/* Keep the persisted total in step with a long uninterrupted run. Called from
 * the runner's idle tick (once per second at most). */
static void run_ms_checkpoint(uint32_t t)
{
    bool due = false;
    taskENTER_CRITICAL(&s_run_mux);
    if (s_run_segment && (uint32_t)(t - s_run_flushed_ms) >= PI_RUN_CHECKPOINT_MS) {
        s_run_flushed_ms = t;
        due = true;
    }
    taskEXIT_CRITICAL(&s_run_mux);
    if (due) {
        run_ms_store();
    }
}

static uint64_t run_ms_total(uint32_t t)
{
    uint64_t total;
    taskENTER_CRITICAL(&s_run_mux);
    total = s_run_ms_base;
    if (s_run_segment) {
        total += (uint64_t)(uint32_t)(t - s_run_seg_start);
    }
    taskEXIT_CRITICAL(&s_run_mux);
    return total;
}

/* Fold the open stretch into the base and close (armed) or open it. Flushes to
 * NVS so a power cut during a run does not lose the elapsed part. */
static void run_ms_switch(bool armed, uint32_t t)
{
    taskENTER_CRITICAL(&s_run_mux);
    const bool was = s_run_segment;
    if (was) {
        s_run_ms_base += (uint64_t)(uint32_t)(t - s_run_seg_start);
    }
    s_run_segment = armed;
    s_run_seg_start = t;
    s_run_flushed_ms = t;
    taskEXIT_CRITICAL(&s_run_mux);
    if (was != armed) {
        run_ms_store();
    }
}

/* Does the state machine consider the device detecting right now? READY counts
 * (armed, waiting for a slot) so the clock follows START..STOP, not the gaps
 * between batches. BOOT/IDLE/STOPPED/ERROR are powered but not working. */
static bool state_is_armed(pi_state_t s)
{
    return s == PI_STATE_READY || s == PI_STATE_RUNNING || s == PI_STATE_PAUSING ||
           s == PI_STATE_RUN || s == PI_STATE_SYNCING;
}

/* Chinese spellings for the state-history lines only. The API's machine
 * fields (state, sched status) stay in their stable ASCII form so the UI, the
 * cloud and the tests keep talking the same vocabulary; this is display text,
 * which the operator reads in the overview's 状态变化 panel. */
static const char *state_cn(pi_state_t s)
{
    switch (s) {
    case PI_STATE_BOOT: return "启动";
    case PI_STATE_IDLE: return "空闲";
    case PI_STATE_READY: return "就绪";
    case PI_STATE_RUNNING: return "运行中";
    case PI_STATE_PAUSING: return "暂停中";
    case PI_STATE_RUN: return "运行";
    case PI_STATE_STOPPED: return "已停止";
    case PI_STATE_SYNCING: return "同步中";
    case PI_STATE_ERROR: return "错误";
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

static void history_add(pi_state_t from, pi_state_t to, const char *reason, uint32_t at)
{
    /* Format into a local line first: the reader may be copying the slot. */
    char line[sizeof(s_history[0])];
    snprintf(line, sizeof(line), "%u 秒 %s → %s %s", (unsigned)at,
             state_cn(from), state_cn(to), reason_cn(reason));
    taskENTER_CRITICAL(&s_history_mux);
    memcpy(s_history[s_history_head], line, sizeof(line));
    s_history_head = (s_history_head + 1) % PI_HISTORY_LEN;
    if (s_history_count < PI_HISTORY_LEN) {
        s_history_count++;
    }
    taskEXIT_CRITICAL(&s_history_mux);
}

static void apply_event(const pi_event_msg_t *m)
{
    const pi_state_t from = s_state;
    const bool was_armed = s_shell.armed;
    pi_state_t to = from;
    if (pi_shell_event(&s_state, &s_shell, m->ev, m->at_ms, &to)) {
        s_since_ms = m->at_ms;
        if (to != from) {
            history_add(from, to, s_shell.last_reason, m->at_ms);
            ESP_LOGI(TAG, "state %s -> %s (%s)", pi_state_name(from),
                     pi_state_name(to), s_shell.last_reason);
            run_ms_switch(state_is_armed(to), m->at_ms);
        }
        /* 激活的瞬间就是「新一轮」的开始：run_id 递增，checker / fetch 看到
         * 编号变化就清掉上一轮留下的「已检 / 已拉」标记。只在 armed 由 false
         * 变 true 时递增，所以运行中发生的 RUNNING↔READY 之类的转换不会
         * 把同一轮切成两轮。 */
        if (!was_armed && s_shell.armed) {
            taskENTER_CRITICAL(&s_snap_mux);
            s_run_id++;
            taskEXIT_CRITICAL(&s_snap_mux);
        }
        if (to == PI_STATE_RUNNING || to == PI_STATE_READY) {
            taskENTER_CRITICAL(&s_snap_mux);
            s_cycles++;
            taskEXIT_CRITICAL(&s_snap_mux);
        }
    }
}

static void runner_task(void *arg)
{
    (void)arg;
    pi_event_msg_t msg;
    for (;;) {
        if (xQueueReceive(s_queue, &msg, pdMS_TO_TICKS(100)) != pdTRUE) {
            /* Periodic safety net: a drain that never reports finishes on its
             * own so a wedged connection cannot hold PAUSING forever. */
            pi_state_t before = s_state;
            const uint32_t t = now_ms();
            pi_shell_tick(&s_state, &s_shell, t);
            if (s_state != before) {
                s_since_ms = t;
                history_add(before, s_state, s_shell.last_reason, t);
                ESP_LOGI(TAG, "state %s -> %s (drain timeout)", pi_state_name(before),
                         pi_state_name(s_state));
                run_ms_switch(state_is_armed(s_state), t);
            }
            /* The idle path is the only tick the runner gets, so the run-time
             * checkpoint hangs off it: at most one NVS write per minute. */
            run_ms_checkpoint(t);
            continue;
        }
        apply_event(&msg);
    }
}

bool pi_state_start(void)
{
    if (s_queue != NULL) {
        return true;
    }
    s_queue = xQueueCreate(PI_EVENT_QUEUE_LEN, sizeof(pi_event_msg_t));
    if (s_queue == NULL) {
        return false;
    }
    const uint32_t t = now_ms();
    s_state = PI_STATE_BOOT;
    pi_shell_init(&s_shell, t);
    s_since_ms = t;
    /* Boot is powered but not detecting: the accumulator starts closed and
     * picks up only when a START lands (see apply_event). */
    run_ms_load();
    s_run_segment = false;
    s_run_seg_start = t;
    s_run_flushed_ms = t;
    if (xTaskCreate(runner_task, "pi_state", 3072, NULL, 5, &s_task) != pdPASS) {
        return false;
    }
    return true;
}

bool pi_state_post(pi_event_t ev)
{
    if (s_queue == NULL) {
        return false;
    }
    pi_event_msg_t msg = {.ev = ev, .at_ms = now_ms()};
    return xQueueSend(s_queue, &msg, 0) == pdTRUE;
}

bool pi_state_post_wait(pi_event_t ev, uint32_t timeout_ms)
{
    if (!pi_state_post(ev)) {
        return false;
    }
    /* Poll the armed flag: the runner is the only writer, so a true read means
     * the event was applied rather than merely queued. */
    const TickType_t step = pdMS_TO_TICKS(10);
    uint32_t waited = 0;
    for (;;) {
        pi_state_snapshot_t snap;
        pi_state_snapshot(&snap);
        if (snap.shell.armed == (ev == PI_EV_START)) {
            return true;
        }
        if (waited >= timeout_ms) {
            return false;
        }
        vTaskDelay(step);
        waited += 10;
    }
}

void pi_state_snapshot(pi_state_snapshot_t *out)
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
    out->run_id = s_run_id;
    taskEXIT_CRITICAL(&s_snap_mux);
    /* Outside the critical section: run_ms_total takes its own lock and must
     * not nest, and the value is only ever read as a snapshot. */
    out->run_ms_total = run_ms_total(now_ms());
}

const char *pi_state_current_name(void)
{
    return pi_state_name(s_state);
}

int pi_state_history(char *out, int out_cap)
{
    if (out == NULL || out_cap <= 0) {
        return 0;
    }
    int used = 0;
    out[0] = '\0';
    /* Copy the ring index pair once so a concurrent clear() cannot make the
     * walk read slots that no longer exist. */
    taskENTER_CRITICAL(&s_history_mux);
    const int head = s_history_head;
    const int count = s_history_count;
    taskEXIT_CRITICAL(&s_history_mux);
    for (int i = 0; i < count; i++) {
        int idx = (head - count + i + PI_HISTORY_LEN) % PI_HISTORY_LEN;
        char line[sizeof(s_history[0])];
        taskENTER_CRITICAL(&s_history_mux);
        memcpy(line, s_history[idx], sizeof(line));
        taskEXIT_CRITICAL(&s_history_mux);
        int n = snprintf(out + used, (size_t)(out_cap - used), "%s%s",
                         i ? "\n" : "", line);
        if (n < 0 || n >= out_cap - used) {
            break;
        }
        used += n;
    }
    return used;
}

/* Drop the transition ring ("清空" on the overview's 状态变化 panel). */
void pi_state_history_clear(void)
{
    taskENTER_CRITICAL(&s_history_mux);
    s_history_head = 0;
    s_history_count = 0;
    taskEXIT_CRITICAL(&s_history_mux);
}
