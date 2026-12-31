/* On-flash record formats (stage 2, p2_store).
 *
 * The ESP-IDF layer owns the filesystem; this module owns the *bytes*. Every
 * file is line oriented (`\n` separated) with a one-line header that carries a
 * format tag and a version, so a future firmware can reject or migrate instead
 * of misreading. Records are tab separated and every string field is escaped
 * (`\\` `\t` `\n` `\r`), so a node name containing a tab cannot corrupt the
 * file. That keeps the writer allocation-free: it formats one line at a time
 * into a caller-provided buffer.
 *
 * Files
 *   sources.dat   header + one line per GitHub source (all §4.3 fields)
 *   nodes.dat     header + one line per accepted node (cache + statistics)
 *   seen.dat      header + one line per fingerprint ever seen (dedup memory,
 *                 bounded ring: the oldest line is dropped when full)
 *   progress.dat  header + one line per data source (resume state)
 *
 * Crash safety belongs to the filesystem layer: it writes a `.tmp` file and
 * renames it over the original, so a power cut leaves either the old or the
 * new file, never a half-written one.
 */
#ifndef NODEINSP_CACHE_H
#define NODEINSP_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NI_CACHE_TAG_SOURCES "nisrc"
#define NI_CACHE_TAG_NODES "ninod"
#define NI_CACHE_TAG_SEEN "niseen"
#define NI_CACHE_TAG_PROGRESS "niprg"
#define NI_CACHE_VERSION 1u
/* nodes.dat / seen.dat store node fingerprints. The v2 fingerprint layout
 * hashes every wire-affecting field (BUG-01), so a row written by a v1 build
 * carries a value this build never computes again: keeping it would fill the
 * node table with rows no lookup can hit and no eviction can clear. Those two
 * files therefore carry their own version and are discarded (then rebuilt) on
 * upgrade. sources.dat / progress.dat hold no fingerprint and stay on v1, so
 * the operator's configuration survives. */
#define NI_CACHE_VERSION_FP 2u

/* Worst-case encoded line: nodes carry names, hosts and paths. 512 is enough
 * for two escaped 96-byte fields plus the numeric tail. */
#define NI_CACHE_LINE_MAX 512
/* Longest source URL we accept (GitHub raw URLs are well below this). */
#define NI_SOURCE_URL_MAX 256
#define NI_SOURCE_NAME_MAX 40
#define NI_MAX_SOURCES 16

/* Per-source batch bounds (PRD §4.5). The device layer's ni_config.h uses the
 * same numbers for its global default; the core keeps its own copy so it stays
 * free of ESP-IDF/device headers. */
#define NI_BATCH_MIN 50u
#define NI_BATCH_MAX 500u

/* ------------------------------------------------------------------------- */
/* GitHub data source (PRD §4.3)                                              */
/* ------------------------------------------------------------------------- */

typedef enum {
    /* Online sources cover every remote form the device can fetch (plain
     * HTTPS file, GitHub raw/blob/API URL, generic subscription URL). The
     * format of the body is always sniffed automatically, so the old
     * raw/repo/api/http split no longer exists as a user choice. */
    NI_SRC_TYPE_ONLINE = 0,
    /* Node list pasted into the web UI by the operator. There is no address
     * to fetch, so the collector ingests the pasted body, the scheduler skips
     * it, and the connectivity probe reports LOCAL rather than dialing
     * anything. The stored code stays 4 so sources.dat written by an older
     * build still decodes as local; codes 1..3 are legacy online variants and
     * are read back as ONLINE. */
    NI_SRC_TYPE_LOCAL = 4,
} ni_src_type_t;

/* Synthetic `url` prefix for a local source. Never a valid http(s) URL, so a
 * row that lost its type cannot be mistaken for an online one. */
#define NI_SOURCE_LOCAL_URL_PREFIX "local://"

typedef enum {
    NI_SRC_STATUS_NEW = 0,  /* never fetched */
    NI_SRC_STATUS_OK,
    NI_SRC_STATUS_NOT_MODIFIED,
    NI_SRC_STATUS_HTTP_ERROR,
    NI_SRC_STATUS_NETWORK_ERROR,
    NI_SRC_STATUS_TLS_ERROR,
    NI_SRC_STATUS_TOO_LARGE,
    NI_SRC_STATUS_PARSE_ERROR,
    NI_SRC_STATUS_EMPTY,
} ni_src_status_t;

/* `parser` values are kept in the struct for on-flash compatibility, but the
 * format is always auto-detected: sanitize/decode force it to 0 (auto). */
typedef struct {
    uint16_t source_id;          /* 1..65535, unique per device */
    bool enabled;
    uint8_t priority;            /* lower runs first */
    char name[NI_SOURCE_NAME_MAX];
    char url[NI_SOURCE_URL_MAX];
    uint8_t type;                /* ni_src_type_t */
    uint8_t parser;              /* ni_sub_format_t + 1 (0 = auto) */
    uint32_t fetch_interval_s;
    uint32_t max_download;       /* bytes */
    uint16_t batch_size;         /* 0 = use device default */

    /* runtime state, persisted so the UI shows the last outcome after reboot */
    uint8_t status;              /* ni_src_status_t */
    uint32_t last_fetch;         /* unix seconds, 0 = never */
    uint32_t last_modified;      /* unix seconds from the Last-Modified header */
    uint32_t content_hash;       /* crc32 of the last accepted body */
    uint32_t http_status;        /* last HTTP status code */
    uint32_t nodes_last;         /* nodes parsed on the last successful fetch */
    char etag[48];
    char error[64];              /* short, log-safe; never contains a secret */

    /* Connectivity probe (ds_03). Persisted with the row so the verdict of a
     * "检测" click is still there after a reboot; 0 = never probed. */
    uint8_t probe_verdict;       /* ni_probe_verdict_t */
    uint16_t probe_http_status;  /* 0 when no response */
    uint16_t probe_latency_ms;   /* clamped to 65535 */
    uint32_t probe_at;           /* unix seconds */
    char probe_reason[40];       /* short, log-safe */
} ni_source_t;

/* A local (pasted) source: no address, nothing to fetch. Declared after the
 * struct: a static inline above it cannot use an incomplete type. */
static inline bool ni_source_is_local(const ni_source_t *s)
{
    return s != NULL && s->type == NI_SRC_TYPE_LOCAL;
}

const char *ni_src_type_name(uint8_t t);
const char *ni_src_status_name(uint8_t s);
const char *ni_src_parser_name(uint8_t p);

/* Parse "online"/"local" (legacy "raw"/"repo"/"api"/"http" map to online);
 * unknown -> NI_SRC_TYPE_ONLINE. */
uint8_t ni_src_type_parse(const char *s);
/* Parse "auto"/"txt"/"base64"/"json"/"yaml"; unknown -> 0 (auto). */
uint8_t ni_src_parser_parse(const char *s);

/* Fill *s with the defaults for a new source with the given id. */
void ni_source_defaults(ni_source_t *s, uint16_t id);

/* Validate untrusted input (web form / cloud config). Clamps numeric fields,
 * forces termination, rejects URLs that are not http(s) or contain control
 * characters. Returns true when anything was changed. */
bool ni_source_sanitize(ni_source_t *s);

/* NULL when the source is usable, otherwise a short reason. */
const char *ni_source_validate(const ni_source_t *s);

/* ------------------------------------------------------------------------- */
/* Escaping                                                                   */
/* ------------------------------------------------------------------------- */

/* Writes the escaped form of `in` into `out`. Returns the encoded length, or
 * -1 when it does not fit in `cap`. Always NUL-terminates on success. */
int ni_cache_escape(const char *in, char *out, size_t cap);

/* Inverse of ni_cache_escape. Returns the decoded length or -1. Unescaped
 * trailing text is accepted; a dangling backslash is an error. */
int ni_cache_unescape(const char *in, size_t in_len, char *out, size_t cap);

/* ------------------------------------------------------------------------- */
/* Line-oriented file API                                                     */
/* ------------------------------------------------------------------------- */

/* Writes the header line (no trailing newline) into `out`. Returns length or
 * -1. `extra` is optional and appended after the version (e.g. a timestamp). */
int ni_cache_header(char *out, size_t cap, const char *tag, const char *extra);

/* Checks a header line written by ni_cache_header. Returns false on a missing
 * tag, a different version, or garbage (an old/foreign file must be discarded
 * rather than parsed as nodes). */
bool ni_cache_header_ok(const char *line, size_t len, const char *tag);

/* --- sources.dat --- */
int ni_source_encode(const ni_source_t *s, char *out, size_t cap);
bool ni_source_decode(const char *line, size_t len, ni_source_t *out);

/* --- nodes.dat: one ni_known_node_t line --- */

/* Check status (PRD §6.3). Values are persisted and reported in JSON, so they
 * are stable. UNSUPPORTED is deliberately *not* a kind of INVALID: a mode the
 * device cannot check says nothing about the node (§6.3).
 * (nodeinsp/node.h also declares this enum; the guard keeps one definition.) */
#ifndef NODEINSP_NI_CHECK_STATE_T
#define NODEINSP_NI_CHECK_STATE_T
typedef enum {
    NI_CHECK_PENDING = 0,
    NI_CHECK_CHECKING,
    NI_CHECK_VALID,        /* L3 passed: real proxied request succeeded */
    NI_CHECK_RETEST,       /* failed, waiting for the retry counter */
    NI_CHECK_INVALID,
    NI_CHECK_UNSUPPORTED,
    NI_CHECK_CONFIG_ERROR,
    NI_CHECK_NETWORK_ERROR, /* device-side: says nothing about the node */
    NI_CHECK_AUTH_FAILED,
    NI_CHECK_TIMEOUT,
    NI_CHECK_TLS_ERROR,
    NI_CHECK_REMOTE_ERROR,
    NI_CHECK_COUNT
} ni_check_state_t;
#endif

/* What the device remembers about an accepted proxy between checks.
 * Identity (host, credential) lives in the raw line in seen.dat; this row is
 * the counters plus the address key used for grouping and display. */
typedef struct {
    uint32_t fingerprint;
    uint32_t endpoint;         /* crc32 over host|port: grouping key */
    uint8_t kind;              /* ni_proxy_kind_t (Kind code) */
    uint32_t host_hash;        /* crc32 of the host text, for display/logs */
    uint8_t status;            /* ni_proxy_status_t (ProxyStatus code) */
    uint32_t first_seen;       /* unix seconds */
    uint32_t last_seen;
    uint32_t last_check;
    uint32_t latency_ms;       /* last successful latency, 0 = unknown */
    uint16_t success_count;
    uint16_t fail_count;       /* consecutive failures */
    uint8_t state;             /* ni_check_state_t */
    uint16_t source_id;
    uint32_t config_crc;       /* crc32 of the line text, for change detection */
} ni_proxy_row_t;

/* Convenience alias: the row used to be called a "known node". */
typedef ni_proxy_row_t ni_known_node_t;

/* Encode/decode the statistic record. The proxy's identity and config live in
 * seen.dat as the raw line, so it is not duplicated here. */
int ni_proxy_row_encode(const ni_proxy_row_t *k, char *out, size_t cap);
bool ni_proxy_row_decode(const char *line, size_t len, ni_proxy_row_t *out);

/* --- seen.dat: one fingerprint + raw URI per line --- */
int ni_seen_encode(uint32_t fingerprint, const char *uri, size_t uri_len,
                   char *out, size_t cap);
/* Returns the fingerprint and points *uri at the decoded text (in `buf`). */
bool ni_seen_decode(const char *line, size_t len, uint32_t *fingerprint,
                    char *buf, size_t cap, const char **uri, size_t *uri_len);

/* --- progress.dat: resume state per source --- */
typedef struct {
    uint16_t source_id;
    uint32_t cursor;           /* bytes consumed from the body */
    uint32_t lines;            /* entries seen so far */
    uint32_t accepted;         /* nodes queued so far */
    uint32_t finished_at;      /* unix seconds of the last full pass */
    uint8_t done;              /* 1 = last pass completed */
} ni_progress_t;

int ni_progress_encode(const ni_progress_t *p, char *out, size_t cap);
bool ni_progress_decode(const char *line, size_t len, ni_progress_t *out);

/* Bounded ring floor: dropping the oldest seen entry is safe (a node is then
 * re-parsed once), so the table never grows without limit. */
#define NI_SEEN_CAP_MIN 256u
#define NI_SEEN_CAP_MAX 65536u

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_CACHE_H */
