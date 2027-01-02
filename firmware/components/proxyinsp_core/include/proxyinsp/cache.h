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
#ifndef PROXYINSP_CACHE_H
#define PROXYINSP_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_CACHE_TAG_SOURCES "pxisrc"
#define PI_CACHE_TAG_NODES "pxinod"
#define PI_CACHE_TAG_SEEN "pxiseen"
#define PI_CACHE_TAG_PROGRESS "pxiprg"
#define PI_CACHE_VERSION 1u
/* nodes.dat / seen.dat store node fingerprints. The v2 fingerprint layout
 * hashes every wire-affecting field (BUG-01), so a row written by a v1 build
 * carries a value this build never computes again: keeping it would fill the
 * node table with rows no lookup can hit and no eviction can clear. Those two
 * files therefore carry their own version and are discarded (then rebuilt) on
 * upgrade. sources.dat / progress.dat hold no fingerprint and stay on v1, so
 * the operator's configuration survives. */
#define PI_CACHE_VERSION_FP 2u
/* nodes.dat carries the exit-IP facts of 二次信息更新 from v2 on. A v1 row has
 * no such columns, and it is not worth a migration: the lookup is cheap to
 * repeat and the file is rebuilt by the next check run. seen.dat stays on the
 * fingerprint version (the raw URI is what a re-check needs). */
#define PI_CACHE_VERSION_NODES 2u

/* Worst-case encoded line: nodes carry names, hosts and paths. 512 is enough
 * for two escaped 96-byte fields plus the numeric tail. */
#define PI_CACHE_LINE_MAX 512
/* Longest source URL we accept (GitHub raw URLs are well below this). */
#define PI_SOURCE_URL_MAX 256
#define PI_SOURCE_NAME_MAX 40
#define PI_MAX_SOURCES 16

/* Per-source batch bounds (PRD §4.5). The device layer's pi_config.h uses the
 * same numbers for its global default; the core keeps its own copy so it stays
 * free of ESP-IDF/device headers. */
#define PI_BATCH_MIN 50u
#define PI_BATCH_MAX 500u

/* ------------------------------------------------------------------------- */
/* GitHub data source (PRD §4.3)                                              */
/* ------------------------------------------------------------------------- */

typedef enum {
    /* Online sources cover every remote form the device can fetch (plain
     * HTTPS file, GitHub raw/blob/API URL, generic subscription URL). The
     * format of the body is always sniffed automatically, so the old
     * raw/repo/api/http split no longer exists as a user choice. */
    PI_SRC_TYPE_ONLINE = 0,
    /* Node list pasted into the web UI by the operator. There is no address
     * to fetch, so the collector ingests the pasted body, the scheduler skips
     * it, and the connectivity probe reports LOCAL rather than dialing
     * anything. The stored code stays 4 so sources.dat written by an older
     * build still decodes as local; codes 1..3 are legacy online variants and
     * are read back as ONLINE. */
    PI_SRC_TYPE_LOCAL = 4,
} pi_src_type_t;

/* Synthetic `url` prefix for a local source. Never a valid http(s) URL, so a
 * row that lost its type cannot be mistaken for an online one. */
#define PI_SOURCE_LOCAL_URL_PREFIX "local://"

typedef enum {
    PI_SRC_STATUS_NEW = 0,  /* never fetched */
    PI_SRC_STATUS_OK,
    PI_SRC_STATUS_NOT_MODIFIED,
    PI_SRC_STATUS_HTTP_ERROR,
    PI_SRC_STATUS_NETWORK_ERROR,
    PI_SRC_STATUS_TLS_ERROR,
    PI_SRC_STATUS_TOO_LARGE,
    PI_SRC_STATUS_PARSE_ERROR,
    PI_SRC_STATUS_EMPTY,
} pi_src_status_t;

/* `parser` values are kept in the struct for on-flash compatibility, but the
 * format is always auto-detected: sanitize/decode force it to 0 (auto). */
typedef struct {
    uint16_t source_id;          /* 1..65535, unique per device */
    bool enabled;
    uint8_t priority;            /* lower runs first */
    char name[PI_SOURCE_NAME_MAX];
    char url[PI_SOURCE_URL_MAX];
    uint8_t type;                /* pi_src_type_t */
    uint8_t parser;              /* pi_sub_format_t + 1 (0 = auto) */
    uint32_t fetch_interval_s;
    uint32_t max_download;       /* bytes */
    uint16_t batch_size;         /* 0 = use device default */

    /* runtime state, persisted so the UI shows the last outcome after reboot */
    uint8_t status;              /* pi_src_status_t */
    uint32_t last_fetch;         /* unix seconds, 0 = never */
    uint32_t last_modified;      /* unix seconds from the Last-Modified header */
    uint32_t content_hash;       /* crc32 of the last accepted body */
    uint32_t http_status;        /* last HTTP status code */
    uint32_t nodes_last;         /* nodes parsed on the last successful fetch */
    char etag[48];
    char error[64];              /* short, log-safe; never contains a secret */

    /* Connectivity probe (ds_03). Persisted with the row so the verdict of a
     * "检测" click is still there after a reboot; 0 = never probed. */
    uint8_t probe_verdict;       /* pi_probe_verdict_t */
    uint16_t probe_http_status;  /* 0 when no response */
    uint16_t probe_latency_ms;   /* clamped to 65535 */
    uint32_t probe_at;           /* unix seconds */
    char probe_reason[40];       /* short, log-safe */
} pi_source_t;

/* A local (pasted) source: no address, nothing to fetch. Declared after the
 * struct: a static inline above it cannot use an incomplete type. */
static inline bool pi_source_is_local(const pi_source_t *s)
{
    return s != NULL && s->type == PI_SRC_TYPE_LOCAL;
}

const char *pi_src_type_name(uint8_t t);
const char *pi_src_status_name(uint8_t s);
const char *pi_src_parser_name(uint8_t p);

/* Parse "online"/"local" (legacy "raw"/"repo"/"api"/"http" map to online);
 * unknown -> PI_SRC_TYPE_ONLINE. */
uint8_t pi_src_type_parse(const char *s);
/* Parse "auto"/"txt"/"base64"/"json"/"yaml"; unknown -> 0 (auto). */
uint8_t pi_src_parser_parse(const char *s);

/* Fill *s with the defaults for a new source with the given id. */
void pi_source_defaults(pi_source_t *s, uint16_t id);

/* Validate untrusted input (web form / cloud config). Clamps numeric fields,
 * forces termination, rejects URLs that are not http(s) or contain control
 * characters. Returns true when anything was changed. */
bool pi_source_sanitize(pi_source_t *s);

/* NULL when the source is usable, otherwise a short reason. */
const char *pi_source_validate(const pi_source_t *s);

/* ------------------------------------------------------------------------- */
/* Escaping                                                                   */
/* ------------------------------------------------------------------------- */

/* Writes the escaped form of `in` into `out`. Returns the encoded length, or
 * -1 when it does not fit in `cap`. Always NUL-terminates on success. */
int pi_cache_escape(const char *in, char *out, size_t cap);

/* Inverse of pi_cache_escape. Returns the decoded length or -1. Unescaped
 * trailing text is accepted; a dangling backslash is an error. */
int pi_cache_unescape(const char *in, size_t in_len, char *out, size_t cap);

/* ------------------------------------------------------------------------- */
/* Line-oriented file API                                                     */
/* ------------------------------------------------------------------------- */

/* Writes the header line (no trailing newline) into `out`. Returns length or
 * -1. `extra` is optional and appended after the version (e.g. a timestamp). */
int pi_cache_header(char *out, size_t cap, const char *tag, const char *extra);

/* Checks a header line written by pi_cache_header. Returns false on a missing
 * tag, a different version, or garbage (an old/foreign file must be discarded
 * rather than parsed as nodes). */
bool pi_cache_header_ok(const char *line, size_t len, const char *tag);

/* --- sources.dat --- */
int pi_source_encode(const pi_source_t *s, char *out, size_t cap);
bool pi_source_decode(const char *line, size_t len, pi_source_t *out);

/* --- nodes.dat: one pi_proxy_row_t line --- */

/* Check status (PRD §6.3). Values are persisted and reported in JSON, so they
 * are stable. UNSUPPORTED is deliberately *not* a kind of INVALID: a mode the
 * device cannot check says nothing about the node (§6.3).
 * (proxyinsp/node.h also declares this enum; the guard keeps one definition.) */
#ifndef PROXYINSP_PI_CHECK_STATE_T
#define PROXYINSP_PI_CHECK_STATE_T
typedef enum {
    PI_CHECK_PENDING = 0,
    PI_CHECK_CHECKING,
    PI_CHECK_VALID,        /* L3 passed: real proxied request succeeded */
    PI_CHECK_RETEST,       /* failed, waiting for the retry counter */
    PI_CHECK_INVALID,
    PI_CHECK_UNSUPPORTED,
    PI_CHECK_CONFIG_ERROR,
    PI_CHECK_NETWORK_ERROR, /* device-side: says nothing about the node */
    PI_CHECK_AUTH_FAILED,
    PI_CHECK_TIMEOUT,
    PI_CHECK_TLS_ERROR,
    PI_CHECK_REMOTE_ERROR,
    PI_CHECK_COUNT
} pi_check_state_t;
#endif

/* What the device remembers about an accepted proxy between checks.
 * Identity (host, credential) lives in the raw line in seen.dat; this row is
 * the counters plus the address key used for grouping and display. */
typedef struct {
    uint32_t fingerprint;
    uint32_t endpoint;         /* crc32 over host|port: grouping key */
    uint8_t kind;              /* pi_proxy_kind_t (Kind code) */
    uint32_t host_hash;        /* crc32 of the host text, for display/logs */
    uint8_t status;            /* pi_proxy_status_t (ProxyStatus code) */
    uint32_t first_seen;       /* unix seconds */
    uint32_t last_seen;
    uint32_t last_check;
    uint32_t latency_ms;       /* last successful latency, 0 = unknown */
    uint16_t success_count;
    uint16_t fail_count;       /* consecutive failures */
    uint8_t state;             /* pi_check_state_t */
    uint16_t source_id;
    uint32_t config_crc;       /* crc32 of the line text, for change detection */

    /* 二次信息更新: what the exit-IP lookup said about this node. All zero when
     * the switch was off or the node never passed L3, which the UI reports as
     * "待更新". `enrich_state` is a pi_enrich_state_t, `enrich_risk` a
     * pi_enrich_risk_t and `enrich_conn` a pi_enrich_conn_t; the counters are
     * kept as plain numbers here so cache.h stays free of enrich.h. */
    uint8_t enrich_state;
    uint8_t enrich_risk;
    uint8_t enrich_conn;
    bool enrich_datacenter;    /* exit address is a hosting range */
    bool enrich_vpn;
    bool enrich_proxy;
    bool enrich_tor;
    bool enrich_threat;
    uint32_t enrich_at;        /* unix seconds of the successful lookup */
    char enrich_ip[46];        /* resolved exit address (IPv6 text fits) */
    char enrich_country[48];   /* Chinese-less proper name from the service */
    char enrich_cc[3];         /* ISO alpha-2, shown next to the name */
    char enrich_city[48];
} pi_proxy_row_t;

/* Encode/decode the statistic record. The proxy's identity and config live in
 * seen.dat as the raw line, so it is not duplicated here. */
int pi_proxy_row_encode(const pi_proxy_row_t *k, char *out, size_t cap);
bool pi_proxy_row_decode(const char *line, size_t len, pi_proxy_row_t *out);

/* True when the row carries a successful 二次信息更新 lookup (enrich_state
 * OK). Kept here so callers that only include cache.h can ask the question
 * without also pulling in enrich.h. */
bool pi_proxy_row_is_enriched(const pi_proxy_row_t *k);

/* --- seen.dat: one fingerprint + raw URI per line --- */
int pi_seen_encode(uint32_t fingerprint, const char *uri, size_t uri_len,
                   char *out, size_t cap);
/* Returns the fingerprint and points *uri at the decoded text (in `buf`). */
bool pi_seen_decode(const char *line, size_t len, uint32_t *fingerprint,
                    char *buf, size_t cap, const char **uri, size_t *uri_len);

/* --- progress.dat: resume state per source --- */
typedef struct {
    uint16_t source_id;
    uint32_t cursor;           /* bytes consumed from the body */
    uint32_t lines;            /* entries seen so far */
    uint32_t accepted;         /* nodes queued so far */
    uint32_t finished_at;      /* unix seconds of the last full pass */
    uint8_t done;              /* 1 = last pass completed */
} pi_progress_t;

int pi_progress_encode(const pi_progress_t *p, char *out, size_t cap);
bool pi_progress_decode(const char *line, size_t len, pi_progress_t *out);

/* Bounded ring floor: dropping the oldest seen entry is safe (a node is then
 * re-parsed once), so the table never grows without limit. */
#define PI_SEEN_CAP_MIN 256u
#define PI_SEEN_CAP_MAX 65536u

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_CACHE_H */
