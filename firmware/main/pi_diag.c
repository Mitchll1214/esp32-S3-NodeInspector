/*
 * ProxyInspector — temporary boot diagnostics (stage breadcrumbs in RTC).
 *
 * Purpose: the board reboots ~1.5 s after `pi_state: state BOOT -> IDLE`
 * (StoreProhibited at 0x8200ceca), and the crash signature is identical
 * across separately built images. This file answers "which stage had been
 * reached" without a serial monitor attached at the moment of the crash:
 *
 *   - pi_diag_mark("stage") appends a breadcrumb to a ring buffer in
 *     RTC_NOINIT memory, which survives the panic handler's software reset.
 *   - pi_diag_dump_marks() prints the previous boot's trail first thing on
 *     the next boot, so the log always shows the last stages before death.
 *
 * Note: the IDF panic handler does NOT save its register frame to RTC, so
 * there is nothing to read back except our own breadcrumbs. The PC /
 * EXCVADDR dump still comes from the serial log; symbolising it needs
 * `idf.py monitor` (or addr2line) against the exact ELF that was flashed.
 *
 * Remove this file (and its calls in app_main.c) once the fault is fixed.
 */
#include "pi_diag.h"

#include <inttypes.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"

static const char *TAG = "pi_diag";

static const char *reset_reason_name(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_BROWNOUT: return "brownout";
    case ESP_RST_TASK_WDT: return "task-wdt";
    case ESP_RST_INT_WDT: return "int-wdt";
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_SW: return "software";
    case ESP_RST_DEEPSLEEP: return "deep-sleep";
    default: return "other";
    }
}

/* Breadcrumb trail: 24 chars each, ring of 16 (~400 bytes of RTC slow mem).
 * RTC_NOINIT is neither initialised on reset nor cleared, so the values seen
 * on the first-ever boot are flash garbage: the magic word guards against
 * reporting that garbage as a trail. */
#define PI_DIAG_MARKS 16
#define PI_DIAG_MAGIC 0x4E494447u /* "NIDG" */

static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    volatile uint32_t next;
    char text[PI_DIAG_MARKS][24];
} s_marks;

void pi_diag_dump_marks(void)
{
    if (s_marks.magic != PI_DIAG_MAGIC) {
        /* First boot after power-on (or the region was erased): seed it. */
        memset((void *)&s_marks, 0, sizeof(s_marks));
        s_marks.magic = PI_DIAG_MAGIC;
        ESP_LOGI(TAG, "no previous boot trail (RTC seeded)");
        return;
    }
    ESP_LOGE(TAG, "previous boot breadcrumb trail (reset reason: %s):",
             reset_reason_name(esp_reset_reason()));
    /* Ring order: (next + i) walks oldest -> newest, so the trail reads like
     * the boot log. Empty slots were never written during that boot. */
    for (uint32_t i = 0; i < PI_DIAG_MARKS; i++) {
        const char *m = s_marks.text[(s_marks.next + i) % PI_DIAG_MARKS];
        if (m[0] != '\0') {
            ESP_LOGE(TAG, "  %u: %s", (unsigned)(i + 1), m);
        }
    }
    /* Reset for the boot that is starting now. */
    memset((void *)&s_marks, 0, sizeof(s_marks));
    s_marks.magic = PI_DIAG_MAGIC;
}

void pi_diag_mark(const char *stage)
{
    const uint32_t slot = s_marks.next % PI_DIAG_MARKS;
    strncpy((char *)s_marks.text[slot], stage, sizeof(s_marks.text[slot]) - 1);
    ((char *)s_marks.text[slot])[sizeof(s_marks.text[slot]) - 1] = '\0';
    s_marks.next = (s_marks.next + 1) % PI_DIAG_MARKS;
    ESP_LOGI(TAG, "mark: %s (free heap %" PRIu32 ", min %" PRIu32 ")", stage,
             (uint32_t)esp_get_free_heap_size(),
             (uint32_t)esp_get_minimum_free_heap_size());
}
