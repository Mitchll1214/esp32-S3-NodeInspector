/*
 * Node Inspector — proxy check executor.
 *
 * This is the device half of the checker: it owns the socket/TLS session to
 * the proxy and the one HTTP exchange through the tunnel. Nothing
 * protocol-specific is decided here — the bytes come from nodeinsp_core
 * (ni_handshake_build / ni_handshake_judge, the L3 verdict, the result
 * classification) and the answer goes back there.
 *
 * Check ladder, all inside one timeout budget:
 *   L1  connect to the proxy endpoint (TCP, and TLS when the line is https://)
 *   L2  the proxy's own handshake (ni_handshake_build):
 *         HTTP/HTTPS — CONNECT target:80, read the status line
 *         SOCKS4/4a  — request, read the 8-byte reply, 0x5A is open
 *         SOCKS5     — greeting, credentials + CONNECT in one write, replies
 *   L3  send the L3 probe request through the tunnel and feed the reply into
 *       ni_l3_t; only a proven 2xx (204 empty, or the token) passes.
 *
 * A proxy that passed L2 but failed L3 is reported as its own failure
 * (PROXY_ERROR: it opens a tunnel but does not carry traffic), and a
 * device-side problem (no Wi-Fi, out of memory) is reported as
 * NI_RESULT_DEVICE_OFFLINE / TOO_MANY so it never counts against the proxy.
 */
#ifndef NI_CHECKER_EXEC_H
#define NI_CHECKER_EXEC_H

#include <stdbool.h>
#include <stdint.h>

#include "nodeinsp/check.h"
#include "nodeinsp/l3.h"
/* The Rust core's C ABI (proxy parsing, handshake bytes, plan bits, result
 * bookkeeping). Generated from rust/nodeinsp-core/src/ffi.rs by
 * tools/gen_ffi_header.mjs — see the "Rust core archive" note in
 * firmware/components/nodeinsp_core/CMakeLists.txt. */
#include "nodeinsp/ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Result of checking one proxy, including the evidence the UI/history shows. */
typedef struct {
    ni_result_t result;
    ni_check_reach_t reach;      /* furthest level proven */
    uint32_t latency_ms;         /* effective latency: ttfb_ms when known, else total */
    uint32_t ttfb_ms;            /* probe written -> first reply byte; 0 = none */
    uint32_t total_ms;           /* whole attempt; diagnostic, not latency */
    bool tls;                    /* TLS was part of the connection */
    uint8_t tls_verify;          /* ni_tls_verify_t when tls */
    uint8_t http_status;         /* /100: compact, 0 = none */
    uint16_t l3_bytes;           /* capped; informational */
    char reason[48];             /* log-safe, never contains a credential */
    char checker_version[16];    /* "proxy/1" */
} ni_exec_out_t;

/*
 * Check one proxy line — the entry point the check loop calls.
 *
 * `uri` is the line as stored (a URI or `host:port`), not a ni_node_t: the
 * node parser reports proxy schemes as NOT_TARGET and keeps the scheme for
 * logging only, while the handshake needs it. `out` is always filled; the
 * caller reads `out->result`, never a return value, so an unusable line and
 * a dead proxy say different things (CONFIG_ERROR vs PROXY_ERROR).
 * The probe target is the built-in ni_l3_target_at() list (walked in priority
 * order by the executor); see ni_exec_check_line for the full contract.
 */
void ni_exec_check(const char *uri, size_t uri_len, bool online,
                   uint32_t timeout_ms, ni_exec_out_t *out);

/*
 * Check a proxy line from text, with the full ladder controls.
 *
 * Parses `line` with ni_proxy_parse() and runs the ladder. `target` is the L3
 * probe (NULL walks the built-in ni_l3_target_at() list); `req_id` goes into
 * the probe as X-Nodeinsp-Check (NULL for none). Returns false (and fills `out`
 * with CONFIG_ERROR) when the text cannot be parsed; a parseable line that
 * cannot be checked returns true with CONFIG_ERROR / UNSUPPORTED in
 * `out->result`.
 */
bool ni_exec_check_line(const char *line, size_t line_len, uint8_t default_kind,
                        const ni_l3_target_t *target, const char *req_id,
                        bool online, uint32_t timeout_ms, ni_exec_out_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NI_CHECKER_EXEC_H */
