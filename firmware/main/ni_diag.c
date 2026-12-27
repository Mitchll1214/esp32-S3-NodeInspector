/*
 * Node Inspector — temporary boot diagnostics (panic forensics + stage marks).
 *
 * Purpose: the board reboots about 1.5 s after `ni_state: state BOOT -> IDLE`
 * with a StoreProhibited fault at an address in the flash data window
 * (EXCVADDR 0x8200ceca), and the reported backtrace is identical across
 * separately built images. This file makes such a fault traceable:
 *
 *   - ni_diag_dump_last_panic() reads the frame the panic handler saved in RTC
 *     memory before it rebooted, so the faulting PC is known even when no
 *     serial monitor was attached at the moment of the crash.
 *   - ni_diag_mark("...") stamps the boot sequence, so the last stage reached
 *     before the crash is visible in the next boot's log.
 *
 * Remove this file (and its calls in app_main.c) once the fault is fixed.
 */
#include "ni_diag.h"

#include <inttypes.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"

static const char *TAG = "ni_diag";

/* Mirror of the ESP-IDF panic-saved frame (`panic_info_t`, IDF 5.5
 * components/esp_system/panic.c). It lives in RTC_NOINIT memory and survives
 * the RTC_SW_CPU_RST reset the handler performs:
 *
 *   typedef struct { uint32_t exccause, excvaddr, excsave1..5,
 *                    epc1..7, eps2..6, ps, sar, core_id; } panic_info_t;
 *
 * The layout is pinned by the size check below: a future IDF that reorders it
 * then shows up as a rejected frame instead of a wrong but plausible PC. */
typedef struct {
    uint32_t exccause;
    uint32_t excvaddr;
    uint32_t excsave[5]; /* a0..a3, and the caller's frame bits */
    uint32_t epc1, epc2, epc3, epc4, epc5, epc6, epc7;
    uint32_t eps2, eps3, eps4, eps5, eps6;
    uint32_t ps, sar, core_id;
} ni_diag_panic_info_t;

#define NI_DIAG_MARKS 8

/* Same section the IDF handler uses, so it is restored on the next boot. */
static RTC_NOINIT_ATTR ni_diag_panic_info_t s_panic;
/* Breadcrumbs left by ni_diag_mark(): the last stages reached. */
static RTC_NOINIT_ATTR struct {
    volatile uint32_t next;
    char text[NI_DIAG_MARKS][32];
} s_marks;

_Static_assert(sizeof(ni_diag_panic_info_t) == 25 * 4, "panic_info_t layout");

static bool is_code(uint32_t pc)
{
    /* ESP32-S3 instructions: IROM (0x400D_0000..0x4040_0000), IRAM, and the
     * XIP app at 0x4200_0000+. Data and RTC addresses are not code. */
    return (pc >= 0x400D0000u && pc < 0x40400000u) ||
           (pc >= 0x40370000u && pc < 0x40390000u) ||
           (pc >= 0x42000000u && pc < 0x44000000u);
}

void ni_diag_dump_last_panic(void)
{
    const ni_diag_panic_info_t *const p = &s_panic;
    /* exccause is gated to the panic-handler values (load/store errors and
     * prohibited load/store); anything else means RTC held no frame. */
    const bool is_panic = p->exccause == 3u || p->exccause == 28u ||
                          p->exccause == 29u;
    if (!is_panic || !is_code(p->epc1)) {
        ESP_LOGI(TAG, "no panic frame in RTC (exccause=%" PRIu32
                 " pc=0x%08" PRIx32 ")",
                 (uint32_t)p->exccause, (uint32_t)p->epc1);
        return;
    }
    /* Exccause 29 = StoreProhibited: 0x8200____ is the high bank of the PSRAM
     * data window, so something wrote through a pointer that came out of our
     * own static data (or a miscalculated offset), not a wild stack write. */
    ESP_LOGE(TAG, "LAST PANIC: exccause=%" PRIu32 " excvaddr=0x%08" PRIx32
             " pc=0x%08" PRIx32 " ps=0x%08" PRIx32 " core=%" PRIu32,
             (uint32_t)p->exccause, (uint32_t)p->excvaddr, (uint32_t)p->epc1,
             (uint32_t)p->ps, (uint32_t)p->core_id);
    /* A0 carries the caller's return address in a windowed call: with the PC
     * that is the outer frame of the faulting function. The A1 stack pointer
     * is not part of the saved frame, so no synthesized backtrace is printed
     * here; `idf.py monitor` shows the full list on the crash itself. */
    ESP_LOGE(TAG, "  a0=0x%08" PRIx32 " a2=0x%08" PRIx32 " a3=0x%08" PRIx32
             " a4=0x%08" PRIx32 " a5=0x%08" PRIx32,
             (uint32_t)p->excsave[0], (uint32_t)p->excsave[1],
             (uint32_t)p->excsave[2], (uint32_t)p->excsave[3],
             (uint32_t)p->excsave[4]);
    ESP_LOGE(TAG, "  epc2=0x%08" PRIx32 " epc3=0x%08" PRIx32
             " epc4=0x%08" PRIx32 " epc5=0x%08" PRIx32,
             (uint32_t)p->epc2, (uint32_t)p->epc3, (uint32_t)p->epc4,
             (uint32_t)p->epc5);
    /* CPENABLE (PS bit 18) set => coprocessor/float state was live. */
    ESP_LOGE(TAG, "  cpenable=%" PRIu32, (uint32_t)((p->ps >> 18) & 3u));
    for (uint32_t i = 0; i < NI_DIAG_MARKS; i++) {
        const char *m = s_marks.text[(s_marks.next + i) % NI_DIAG_MARKS];
        if (m[0] != '\0' && m[0] != '\xff') {
            ESP_LOGE(TAG, "  previous mark: %s", m);
        }
    }
}

void ni_diag_mark(const char *stage)
{
    const uint32_t slot = s_marks.next % NI_DIAG_MARKS;
    strncpy((char *)s_marks.text[slot], stage, sizeof(s_marks.text[slot]) - 1);
    ((char *)s_marks.text[slot])[sizeof(s_marks.text[slot]) - 1] = '\0';
    s_marks.next = (s_marks.next + 1) % NI_DIAG_MARKS;
    ESP_LOGI(TAG, "mark: %s (free heap %" PRIu32 ", min ever %" PRIu32 ")",
             stage, (uint32_t)esp_get_free_heap_size(),
             (uint32_t)esp_get_minimum_free_heap_size());
}

void ni_diag_clear_marks(void)
{
    memset((void *)&s_marks, 0, sizeof(s_marks));
}
