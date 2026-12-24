/*
 * Node Inspector — hardware self-check (stage 1).
 *
 * On boot the device reports what it actually has, not what the board's name
 * suggests: flash size, PSRAM size and mode, free internal/PSRAM heap and the
 * largest contiguous internal block. Results are logged and exposed through
 * /api/state.
 */
#ifndef NI_HWINFO_H
#define NI_HWINFO_H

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
} ni_hwinfo_t;

/* Fills `out` and logs the values. Always safe to call after app start. */
void ni_hwinfo_collect(ni_hwinfo_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NI_HWINFO_H */
