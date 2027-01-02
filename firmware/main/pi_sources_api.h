/*
 * ProxyInspector — source management API helpers (stage 2, p2_store).
 *
 * The handlers live in pi_web.cpp; this file only converts between the stored
 * pi_source_t rows and JSON, so the HTTP code stays about HTTP.
 */
#ifndef PI_SOURCES_API_H
#define PI_SOURCES_API_H

#include <stddef.h>

#include "proxyinsp/cache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* GET /api/sources: whole table as {"ok":true,"sources":[...]}. Returns the
 * number of rows encoded, or -1 when the buffer is too small (caller grows it
 * via PI_SOURCES_JSON_MAX and retries once). */
#define PI_SOURCES_JSON_MAX \
    (PI_MAX_SOURCES * (PI_SOURCE_URL_MAX + PI_SOURCE_NAME_MAX + 320) + 256)

/* POST budget (PRD §2.2, bounded input): the largest table body accepted, and
 * the parser pool sized for it. One row costs ~20 values and ~600 bytes of
 * decoded text; 16 rows of 320-char URLs fit comfortably in these caps. */
#define PI_SOURCES_BODY_MAX 16384u
#define PI_SOURCES_JSON_NODES 512
#ifndef PI_SOURCES_ARENA_BYTES
#define PI_SOURCES_ARENA_BYTES (PI_MAX_SOURCES * 1024u)
#endif

int pi_sources_to_json(char *out, size_t cap);

/* POST /api/sources with {"sources":[{...},...]}: replace the whole table.
 * Returns the number stored, or -1 with `err` set (short reason, log-safe). */
int pi_sources_from_body(const char *body, const char **err);

/* POST /api/sources/test {"id":N}: format a one-line summary for the response
 * of a future connectivity probe. Kept here so the JSON shape is in one place. */
int pi_source_summary_json(const pi_source_t *s, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* PI_SOURCES_API_H */
