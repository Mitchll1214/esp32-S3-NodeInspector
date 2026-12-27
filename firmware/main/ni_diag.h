/* Temporary boot diagnostics: see ni_diag.c. Remove with the implementation. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Prints the frame the panic handler saved before the previous reboot, plus
 * the breadcrumbs ni_diag_mark() left behind (one log line when there was no
 * panic). Call first in app_main(). */
void ni_diag_dump_last_panic(void);

/* Breadcrumb for the boot sequence: "mark: <stage>" plus heap figures. */
void ni_diag_mark(const char *stage);

/* Forgets the breadcrumbs of the previous boot (after they were reported). */
void ni_diag_clear_marks(void);

#ifdef __cplusplus
}
#endif
