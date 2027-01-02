/* Temporary boot diagnostics: see pi_diag.c. Remove with the implementation. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Prints the previous boot's breadcrumb trail from RTC memory (if the
 * previous boot recorded any before dying) and reseeds the ring for the boot
 * that is starting. Call first in app_main(). */
void pi_diag_dump_marks(void);

/* Records a boot-stage breadcrumb in RTC memory (printed by the next boot)
 * and logs it with the current heap figures. */
void pi_diag_mark(const char *stage);

#ifdef __cplusplus
}
#endif
