/*
 * ProxyInspector — proxy check executor.
 *
 * This is the device half of the checker: it owns the socket/TLS session to
 * the proxy and the one HTTP exchange through the tunnel. Nothing
 * protocol-specific is decided here — the bytes come from proxyinsp_core
 * (pi_handshake_build / pi_handshake_judge, the L3 verdict, the result
 * classification) and the answer goes back there.
 *
 * Check ladder, all inside one timeout budget:
 *   L1  connect to the proxy endpoint (TCP, and TLS when the line is https://)
 *   L2  the proxy's own handshake (pi_handshake_build):
 *         HTTP/HTTPS — CONNECT target:80, read the status line
 *         SOCKS4/4a  — request, read the 8-byte reply, 0x5A is open
 *         SOCKS5     — greeting, credentials + CONNECT in one write, replies
 *   L3  send the L3 probe request through the tunnel and feed the reply into
 *       pi_l3_t; only a proven 2xx (204 empty, or the token) passes.
 *
 * A proxy that passed L2 but failed L3 is reported as its own failure
 * (PROXY_ERROR: it opens a tunnel but does not carry traffic), and a
 * device-side problem (no Wi-Fi, out of memory) is reported as
 * PI_RESULT_DEVICE_OFFLINE / TOO_MANY so it never counts against the proxy.
 */
#ifndef PI_CHECKER_EXEC_H
#define PI_CHECKER_EXEC_H

#include <stdbool.h>
#include <stdint.h>

#include "proxyinsp/check.h"
#include "proxyinsp/l3.h"
/* The Rust core's C ABI (proxy parsing, handshake bytes, plan bits, result
 * bookkeeping). Generated from rust/proxyinsp-core/src/ffi.rs by
 * tools/gen_ffi_header.mjs — see the "Rust core archive" note in
 * firmware/components/proxyinsp_core/CMakeLists.txt. */
#include "proxyinsp/ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Result of checking one proxy, including the evidence the UI/history shows. */
typedef struct {
    pi_result_t result;
    pi_check_reach_t reach;      /* furthest level proven */
    uint32_t latency_ms;         /* effective latency: ttfb_ms when known, else total */
    uint32_t ttfb_ms;            /* probe written -> first reply byte; 0 = none */
    uint32_t total_ms;           /* whole attempt; diagnostic, not latency */
    bool tls;                    /* TLS was part of the connection */
    uint8_t tls_verify;          /* pi_tls_verify_t when tls */
    uint8_t http_status;         /* /100: compact, 0 = none */
    uint16_t l3_bytes;           /* capped; informational */
    char reason[48];             /* log-safe, never contains a credential */
    char checker_version[16];    /* "proxy/1" */
} pi_exec_out_t;

/*
 * Check one proxy line — the entry point the check loop calls.
 *
 * `uri` is the line as stored (a URI or `host:port`), not a pi_node_t: the
 * node parser reports proxy schemes as NOT_TARGET and keeps the scheme for
 * logging only, while the handshake needs it. `out` is always filled; the
 * caller reads `out->result`, never a return value, so an unusable line and
 * a dead proxy say different things (CONFIG_ERROR vs PROXY_ERROR).
 * The probe target is the built-in pi_l3_target_at() list (walked in priority
 * order by the executor); see pi_exec_check_line for the full contract.
 */
void pi_exec_check(const char *uri, size_t uri_len, bool online,
                   uint32_t timeout_ms, pi_exec_out_t *out);

/*
 * Check a proxy line from text, with the full ladder controls.
 *
 * Parses `line` with pi_proxy_parse() and runs the ladder. `target` is the L3
 * probe (NULL walks the built-in pi_l3_target_at() list); `req_id` goes into
 * the probe as X-Proxyinsp-Check (NULL for none). Returns false (and fills `out`
 * with CONFIG_ERROR) when the text cannot be parsed; a parseable line that
 * cannot be checked returns true with CONFIG_ERROR / UNSUPPORTED in
 * `out->result`.
 */
bool pi_exec_check_line(const char *line, size_t line_len, uint8_t default_kind,
                        const pi_l3_target_t *target, const char *req_id,
                        bool online, uint32_t timeout_ms, pi_exec_out_t *out);

/*
 * One plain-HTTP GET through the proxy's tunnel. Used by 二次信息更新 to read
 * the exit address: geojs can only answer for an address it is told, so the
 * device first asks an echo service THROUGH the proxy.
 *
 * Parses `line` with pi_proxy_load(), opens the tunnel to `host`:80 with the
 * proxy's own handshake (same ladder as a check), sends GET `path`, and stores
 * just the reply body in `body` (NUL terminated; *body_len is its length).
 * Returns false when the line is unusable, the tunnel fails, or no complete
 * HTTP response arrives inside `timeout_ms` — the caller marks the row
 * 获取失败 and moves on.
 */
bool pi_exec_tunnel_http_line(const char *line, size_t line_len,
                              const char *host, const char *path,
                              uint32_t timeout_ms,
                              char *body, size_t body_cap, size_t *body_len);

#ifdef __cplusplus
}
#endif

#endif /* PI_CHECKER_EXEC_H */
