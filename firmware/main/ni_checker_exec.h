/*
 * Node Inspector — protocol check executor (stage 3.5).
 *
 * This is the device half of the checker: it owns the socket/TLS stream and
 * drives the host-tested pure-C parts (VLESS/Trojan framing, L3 verdict,
 * check-result classification). Nothing protocol-specific is decided here —
 * the bytes come from nodeinsp_core and the verdict goes back there.
 *
 * Check ladder (PRD §6.2), all inside one timeout budget:
 *   L1  connect to the node endpoint (TCP, and TLS when the node has it)
 *   L2  optional WS upgrade, then the protocol's own handshake:
 *         VLESS  — request header, read the server's version/addon header
 *         Trojan — SHA224 password line + SOCKS-shaped target, no reply
 *   L3  send the same HTTP/1.1 probe request through the tunnel and feed the
 *       reply into ni_l3_t; only a 2xx body carrying the probe token passes.
 *
 * A node that passed L2 but failed L3 is reported as its own failure, and a
 * device-side problem (no Wi-Fi, out of memory) is reported as
 * NI_RESULT_DEVICE_OFFLINE / TOO_MANY so it never counts against the node.
 */
#ifndef NI_CHECKER_EXEC_H
#define NI_CHECKER_EXEC_H

#include <stdbool.h>
#include <stdint.h>

#include "nodeinsp/check.h"
#include "nodeinsp/node.h"
/* The Rust core's C ABI (proxy parsing, handshake bytes, plan bits, result
 * bookkeeping). Generated from rust/nodeinsp-core/src/ffi.rs by
 * tools/gen_ffi_header.mjs — see the "Rust core archive" note in
 * firmware/components/nodeinsp_core/CMakeLists.txt. */
#include "nodeinsp/ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Result of checking one node, including the evidence the UI/history shows. */
typedef struct {
    ni_result_t result;
    ni_check_reach_t reach;      /* furthest level proven */
    uint32_t latency_ms;         /* effective latency: ttfb_ms when known, else total */
    uint32_t ttfb_ms;            /* request written -> first reply byte; 0 = none */
    uint32_t total_ms;           /* whole L1..L3 check; diagnostic, not latency */
    bool tls;                    /* TLS was part of the connection */
    uint8_t tls_verify;          /* ni_tls_verify_t when tls */
    uint8_t http_status;         /* /100: compact, 0 = none */
    uint16_t l3_bytes;           /* capped; informational */
    char reason[48];             /* log-safe, never contains a credential */
    char checker_version[16];    /* "vless/1", "trojan/1", ... */
} ni_exec_out_t;

/*
 * Run the full L1→L3 ladder for one parsed node.
 *
 * `node` is the result of ni_node_parse_line() (or a re-parse of the stored
 * URI in the checker). `online` is the device's own connectivity: when false
 * the call returns DEVICE_OFFLINE without touching the network.
 */
void ni_exec_check(const ni_node_t *node, bool online, uint32_t timeout_ms,
                   ni_exec_out_t *out);

/*
 * Parse a stored subscription URI back into a node and run the ladder.
 * Returns false (and fills `out` with CONFIG_ERROR/UNSUPPORTED) when the URI
 * no longer parses to a checkable node.
 */
bool ni_exec_check_uri(const char *uri, size_t uri_len, bool online,
                       uint32_t timeout_ms, ni_exec_out_t *out);

/* True when this device has an executor for the node's protocol/mode. */
bool ni_exec_supported(const ni_node_t *node);

#ifdef __cplusplus
}
#endif

#endif /* NI_CHECKER_EXEC_H */
