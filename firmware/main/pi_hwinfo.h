/*
 * ProxyInspector — hardware self-check (stage 1).
 *
 * On boot the device reports what it actually has, not what the board's name
 * suggests: flash size, PSRAM size and mode, free internal/PSRAM heap and the
 * largest contiguous internal block. Results are logged and exposed through
 * /api/state.
 */
#ifndef PI_HWINFO_H
#define PI_HWINFO_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t flash_size;        /* bytes, 0 when unknown */
    uint32_t psram_size;        /* bytes, 0 when absent */
    uint32_t free_heap;         /* internal free, bytes */
    uint32_t largest_internal;  /* largest contiguous internal block, bytes */
    uint32_t free_psram;        /* bytes */
    uint32_t largest_psram;     /* bytes */
    uint8_t chip_cores;
    uint8_t chip_revision;
    bool psram_ok;
} pi_hwinfo_t;

/* Fills `out` and logs the values. Always safe to call after app start. */
void pi_hwinfo_collect(pi_hwinfo_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PI_HWINFO_H */
