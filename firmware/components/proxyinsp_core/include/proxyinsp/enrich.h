/* Proxy enrichment ("二次信息更新"): what an IPinfo-style lookup says about the
 * exit address of an already VALID proxy.
 *
 * The check ladder (pi_check_*) proves a tunnel works; it says nothing about
 * *where* the traffic comes out or whether that address is a hosting range used
 * by VPN/proxy farms. The 有效代理 page shows those two things, so once a proxy
 * passes L3 the device asks ipinfo.dkly.net about its exit IP and stores the
 * answer next to the check counters.
 *
 * This module owns the parts that must be testable on a host:
 *   - decoding the documented response (tolerant: any field may be absent)
 *   - the Chinese wording of every verdict shown in the UI
 *   - the per-minute request budget (the service allows 60/min, shared with
 *     every other caller of the same key)
 * Nothing here performs I/O: pi_enrich.c does the request and hands the body
 * in, exactly like pi_check.c takes a transport outcome.
 *
 * Response subset used (documented at ipinfo.dkly.net/zh/documentation):
 *   ip
 *   connection.type                  isp | hosting | business | education
 *   location.country.code / .name
 *   location.city
 *   security.is_vpn / is_proxy / is_tor / is_threat / is_cloud_provider /
 *           is_abuser / is_datacenter
 */
#ifndef PROXYINSP_ENRICH_H
#define PROXYINSP_ENRICH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Connection types the service documents. Anything else decodes as UNKNOWN and
 * the UI shows the raw word instead of guessing a category. */
typedef enum {
    PI_ENRICH_CONN_UNKNOWN = 0,
    PI_ENRICH_CONN_ISP,      /* residential / consumer line */
    PI_ENRICH_CONN_HOSTING,  /* datacenter */
    PI_ENRICH_CONN_BUSINESS,
    PI_ENRICH_CONN_EDUCATION,
} pi_enrich_conn_t;

/* Overall risk level, derived from the security flags. The order is the
 * severity order: a higher value is worse, so the UI can sort and colour by it
 * with a plain comparison. */
typedef enum {
    PI_ENRICH_RISK_UNKNOWN = 0, /* service returned no security data */
    PI_ENRICH_RISK_LOW,
    PI_ENRICH_RISK_MEDIUM, /* flagged for something, but not a known exit node */
    PI_ENRICH_RISK_HIGH,   /* proxy / VPN / Tor exit: a known tunnelling range */
} pi_enrich_risk_t;

/* Longest exit address accepted (IPv6 text form). */
#define PI_ENRICH_IP_MAX 46
/* Country name (Russian/Portuguese names are the long ones; 48 covers them). */
#define PI_ENRICH_COUNTRY_MAX 48
#define PI_ENRICH_CITY_MAX 48
/* Compact ISO-3166 alpha-2 for the table cell next to the country name. */
#define PI_ENRICH_CC_MAX 3

/* One decoded lookup. Every string is NUL terminated and already truncated to
 * fit, so a caller can print it directly. */
typedef struct {
    /* Exactly one of these says why the record has no data:
     *   state OK        -> fields below are filled in
     *   state PENDING   -> never looked up yet
     *   state ERROR     -> the request failed (service unreachable, bad key) */
    uint8_t state; /* pi_enrich_state_t */
    uint8_t risk;  /* pi_enrich_risk_t */
    uint8_t conn;  /* pi_enrich_conn_t */
    /* security.is_datacenter / is_cloud_provider: a hosting range even when
     * connection.type is missing (the API gains fields; this stays usable). */
    bool datacenter;
    bool is_vpn;
    bool is_proxy;
    bool is_tor;
    bool is_threat;
    uint32_t at; /* unix seconds of the successful lookup, 0 = never */
    char ip[PI_ENRICH_IP_MAX];
    char country[PI_ENRICH_COUNTRY_MAX];
    char cc[PI_ENRICH_CC_MAX];
    char city[PI_ENRICH_CITY_MAX];
} pi_enrich_info_t;

typedef enum {
    PI_ENRICH_STATE_PENDING = 0, /* not looked up (yet) */
    PI_ENRICH_STATE_OK,
    PI_ENRICH_STATE_ERROR,
} pi_enrich_state_t;

/* Which lookup produced the record. Kept out of pi_enrich_info_t so the struct
 * stays a plain value type; the caller stores it beside the record. */

/* Chinese labels for everything the UI prints. Never NULL. */
const char *pi_enrich_state_name(pi_enrich_state_t s);
/* "住宅/ISP", "数据中心(机房)", "商业网络", "教育网络", "未知". */
const char *pi_enrich_conn_name(pi_enrich_conn_t c);
/* "低", "中", "高", "未知". */
const char *pi_enrich_risk_name(pi_enrich_risk_t r);
/* "住宅" / "机房" family answer for the table: true when the exit address looks
 * like a datacenter, i.e. the proxy is NOT a residential line. Missing data
 * answers false and the UI falls back to the "未知" wording. */
bool pi_enrich_is_datacenter(const pi_enrich_info_t *e);

/* Decode one response body. Returns true when the body held at least the
 * address or one location field; false for garbage, an error document
 * ({"code":...}) or an empty body, and then *out is marked ERROR.
 *
 * `out` is fully initialised: absent fields are left empty rather than inherited
 * from whatever the struct held before. */
bool pi_enrich_parse(const char *json, size_t len, pi_enrich_info_t *out);

/* Risk level from the security flags (exposed for tests and for the device
 * layer, which re-derives it when only the flags survive). `has_security` is
 * false when the response carried no security object at all: that is UNKNOWN,
 * not LOW, because "no provider checked this" is not "safe". */
pi_enrich_risk_t pi_enrich_risk_for(bool has_security, bool vpn, bool proxy,
                                    bool tor, bool threat);

/* ------------------------------------------------------------------------- */
/* Request budget: at most `limit` lookups in any rolling 60 s window          */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t window_start_s; /* unix seconds of the current window */
    uint16_t used;           /* lookups already spent in that window */
    uint16_t limit;          /* 0 = unlimited */
} pi_enrich_budget_t;

/* The documented limit: 60 requests per minute, every plan. */
#define PI_ENRICH_LIMIT_PER_MIN 60u

void pi_enrich_budget_init(pi_enrich_budget_t *b, uint16_t limit);

/* True and consumes one slot when the caller may send a request now. When the
 * window has rolled over the counter resets first, so a burst of 60 right
 * before the minute boundary does not block the next 60 after it. */
bool pi_enrich_budget_take(pi_enrich_budget_t *b, uint32_t now_s);

/* Seconds until a slot frees up (0 when one is available now). */
uint32_t pi_enrich_budget_wait_s(const pi_enrich_budget_t *b, uint32_t now_s);

/* How many lookups are left in the current window. */
uint16_t pi_enrich_budget_left(const pi_enrich_budget_t *b, uint32_t now_s);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_ENRICH_H */
