/*
 * Node Inspector — source management API helpers (stage 2, p2_store).
 *
 * The handlers live in ni_web.cpp; this file only converts between the stored
 * ni_source_t rows and JSON, so the HTTP code stays about HTTP.
 */
#ifndef NI_SOURCES_API_H
#define NI_SOURCES_API_H

#include <stddef.h>

#include "nodeinsp/cache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* GET /api/sources: whole table as {"ok":true,"sources":[...]}. Returns the
 * number of rows encoded, or -1 when the buffer is too small (caller grows it
 * via NI_SOURCES_JSON_MAX and retries once). */
#define NI_SOURCES_JSON_MAX \
    (NI_MAX_SOURCES * (NI_SOURCE_URL_MAX + NI_SOURCE_NAME_MAX + 320) + 256)

/* POST budget (PRD §2.2, bounded input): the largest table body accepted, and
 * the parser pool sized for it. One row costs ~20 values and ~600 bytes of
 * decoded text; 16 rows of 320-char URLs fit comfortably in these caps. */
#define NI_SOURCES_BODY_MAX 16384u
#define NI_SOURCES_JSON_NODES 512
#ifndef NI_SOURCES_ARENA_BYTES
#define NI_SOURCES_ARENA_BYTES (NI_MAX_SOURCES * 1024u)
#endif

int ni_sources_to_json(char *out, size_t cap);

/* POST /api/sources with {"sources":[{...},...]}: replace the whole table.
 * Returns the number stored, or -1 with `err` set (short reason, log-safe). */
int ni_sources_from_body(const char *body, const char **err);

/* POST /api/sources/test {"id":N}: format a one-line summary for the response
 * of a future connectivity probe. Kept here so the JSON shape is in one place. */
int ni_source_summary_json(const ni_source_t *s, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* NI_SOURCES_API_H */
