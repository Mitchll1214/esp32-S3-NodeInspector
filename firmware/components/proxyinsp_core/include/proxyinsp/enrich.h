/* Proxy enrichment ("二次信息更新"): the country / city the exit address of a
 * VALID proxy sits in, via get.geojs.io.
 *
 * The check ladder (pi_check_*) proves a tunnel works; it says nothing about
 * *where* the traffic comes out. The 有效代理 page shows that location, so
 * once a proxy passes L3 the device asks get.geojs.io about the exit address
 * and stores the answer next to the check counters.
 *
 * Two-step lookup (see pi_enrich_task.c for the I/O half):
 *   1. the exit address itself comes from a plain-HTTP echo fetched THROUGH
 *      the proxy tunnel (geojs only answers for an IP it is told, and the
 *      device's own address is not the exit);
 *   2. the device asks get.geojs.io/v1/ip/geo/<ip>.json directly (HTTPS) for
 *      country / city.
 *
 * This module owns the parts that must be testable on a host:
 *   - decoding the geojs response (tolerant: any field may be absent)
 *   - the Chinese wording of every verdict shown in the UI
 *   - picking the exit address out of the echo service's reply formats
 * Nothing here performs I/O: the device layer fetches and hands the body in,
 * exactly like pi_check.c takes a transport outcome.
 *
 * geojs response subset used (https://get.geojs.io/v1/ip/geo/<ip>.json):
 *   ip, country, country_code, city
 */
#ifndef PROXYINSP_ENRICH_H
#define PROXYINSP_ENRICH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Longest exit address accepted (IPv6 text form). */
#define PI_ENRICH_IP_MAX 46
/* Country name (the long official names are covered by 48). */
#define PI_ENRICH_COUNTRY_MAX 48
#define PI_ENRICH_CITY_MAX 48
/* Compact ISO-3166 alpha-2 shown next to the country name. */
#define PI_ENRICH_CC_MAX 3

/* One decoded lookup. Every string is NUL terminated and already truncated to
 * fit, so a caller can print it directly. */
typedef struct {
    /* Exactly one of these says why the record has no data:
     *   state OK        -> fields below are filled in
     *   state PENDING   -> never looked up yet
     *   state ERROR     -> a step failed (tunnel, echo, geojs unreachable) */
    uint8_t state; /* pi_enrich_state_t */
    uint32_t at;   /* unix seconds of the successful lookup, 0 = never */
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

/* Chinese labels for everything the UI prints. Never NULL. */
const char *pi_enrich_state_name(pi_enrich_state_t s);

/* Decode one geojs response body. Returns true when the body named at least
 * the requesting IP or one location field; false for garbage or an empty body,
 * and then *out is marked ERROR.
 *
 * `out` is fully initialised: absent fields are left empty rather than
 * inherited from whatever the struct held before. */
bool pi_enrich_parse(const char *json, size_t len, pi_enrich_info_t *out);

/* Extract the exit address from an echo-service reply. Accepts the formats of
 * the services the device tries, in this order:
 *   - a bare "1.2.3.4\n" body (ipify)
 *   - Cloudflare's cdn-cgi/trace "key=value" lines ("ip=1.2.3.4")
 * Returns false (and leaves *out empty) when no address is found. */
bool pi_enrich_exit_ip(const char *body, size_t len, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_ENRICH_H */
