/* L3 proxy-access verdict (stage 3, p3_l3). Pure C, allocation-free.
 * See l3.h for the contract and the reasoning behind the probe design.
 *
 * The parser is a byte-at-a-time state machine with three phases and it stores
 * only what the verdict needs:
 *
 *   - the status code (and "was this HTTP/1.x at all"), which decides whether
 *     the body can ever matter
 *   - the body-scan window (NI_L3_TOKEN_LEN - 1 bytes of tail), because a token
 *     may be split across recv() calls
 *   - for chunked bodies, the chunk state, so the token is searched in the
 *     *de-chunked* bytes the target sent rather than in chunk framing
 *
 * No global state: every byte of state lives in the caller's ni_l3_t, so two
 * concurrent checks (sched concurrency 2) cannot interfere. An earlier draft
 * kept the body window in a file-static and would have merged two nodes' bodies.
 */
#include "nodeinsp/l3.h"

#include <stdio.h>
#include <string.h>

/* The default probe. A public "204 No Content" endpoint: the reply carries no
 * body at all, which is the shape a captive portal or an intercepting proxy
 * cannot produce (it always has something to show the user), and it is served
 * by a global anycast CDN so the measurement is the tunnel's latency, not a
 * distant origin's. Diagnostic mode, hence plain HTTP over the tunnel rather
 * than a nested TLS handshake we cannot verify against this hostname. */
#define NI_L3_DEFAULT_HOST "www.gstatic.com"
#define NI_L3_DEFAULT_PATH "/generate_204"
#define NI_L3_TOKEN_LEN (sizeof(NI_L3_TOKEN) - 1u)
#define NI_L3_LINE_MAX 128u /* status line, held inside ni_l3_t */

bool ni_l3_default_target(ni_l3_target_t *out)
{
    if (out == NULL) {
        return false;
    }
    if (strlen(NI_L3_DEFAULT_HOST) >= sizeof(out->host) ||
        strlen(NI_L3_DEFAULT_PATH) >= sizeof(out->path)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->host, NI_L3_DEFAULT_HOST, strlen(NI_L3_DEFAULT_HOST));
    memcpy(out->path, NI_L3_DEFAULT_PATH, strlen(NI_L3_DEFAULT_PATH));
    out->proof = NI_L3_PROOF_NO_CONTENT;
    return true;
}

bool ni_l3_target_from(const char *host, const char *path, ni_l3_target_t *out)
{
    if (out == NULL) {
        return false;
    }
    /* No host: the operator has not overridden anything, so the built-in
     * target stands (never an empty Host header). */
    if (host == NULL || host[0] == '\0') {
        return ni_l3_default_target(out);
    }
    if (path == NULL || path[0] == '\0') {
        path = NI_L3_DEFAULT_PATH;
    }
    const size_t hlen = strlen(host);
    const size_t plen = strlen(path);
    /* Refuse anything that would not fit or would inject a header: a Host or
     * request line containing CR/LF/space is never a legitimate target. */
    if (hlen >= sizeof(out->host) || plen >= sizeof(out->path) || path[0] != '/') {
        return false;
    }
    for (const char *p = host; *p; p++) {
        if ((unsigned char)*p <= 0x20 || *p == 0x7F) {
            return false;
        }
    }
    for (const char *p = path; *p; p++) {
        if ((unsigned char)*p <= 0x20 || *p == 0x7F) {
            return false;
        }
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->host, host, hlen);
    memcpy(out->path, path, plen);
    out->proof = NI_L3_PROOF_NO_CONTENT;
    return true;
}

size_t ni_l3_build_request_for(const ni_l3_target_t *target, const char *req_id,
                               uint8_t *out, size_t cap)
{
    if (out == NULL || cap == 0) {
        return 0;
    }
    ni_l3_target_t local;
    if (target == NULL) {
        if (!ni_l3_default_target(&local)) {
            return 0;
        }
        target = &local;
    }
    if (target->host[0] == '\0' || target->path[0] != '/') {
        return 0;
    }
    size_t scope = 0;
    if (req_id != NULL && req_id[0] != '\0') {
        if (strlen(req_id) > 32u) {
            return 0; /* a check id is short; anything long is a caller bug */
        }
        for (const char *c = req_id; *c; c++) {
            if (*c < 0x21 || *c > 0x7E) {
                return 0; /* no CR/LF or non-ASCII: header injection guard */
            }
        }
        scope = (size_t)snprintf((char *)out, cap,
                                 "GET %s HTTP/1.1\r\n"
                                 "Host: %s\r\n"
                                 "User-Agent: nodeinsp/l3\r\n"
                                 "Accept: */*\r\n"
                                 "Connection: close\r\n"
                                 "X-Nodeinsp-Check: %s\r\n"
                                 "\r\n",
                                 target->path, target->host, req_id);
    } else {
        scope = (size_t)snprintf((char *)out, cap,
                                 "GET %s HTTP/1.1\r\n"
                                 "Host: %s\r\n"
                                 "User-Agent: nodeinsp/l3\r\n"
                                 "Accept: */*\r\n"
                                 "Connection: close\r\n"
                                 "\r\n",
                                 target->path, target->host);
    }
    if (scope == 0 || scope >= cap) {
        return 0; /* snprintf truncated: refuse rather than send a cut request */
    }
    return scope;
}

size_t ni_l3_build_request(const char *req_id, uint8_t *out, size_t cap)
{
    return ni_l3_build_request_for(NULL, req_id, out, cap);
}

/* --- small helpers ------------------------------------------------------- */

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/* Case-insensitive compare of [s, s+n) with a lowercase literal. */
static bool icase_eq(const char *s, size_t n, const char *lit)
{
    if (n != strlen(lit)) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (lower(s[i]) != lit[i]) {
            return false;
        }
    }
    return true;
}

static bool icase_starts(const char *s, size_t n, const char *lit)
{
    const size_t m = strlen(lit);
    if (n < m) {
        return false;
    }
    return icase_eq(s, m, lit);
}

void ni_l3_init(ni_l3_t *p)
{
    if (p != NULL) {
        memset(p, 0, sizeof(*p));
        p->phase = NI_L3_PHASE_STATUS;
        p->proof = NI_L3_PROOF_NO_CONTENT; /* what the default target proves */
    }
}

/* True when the response in hand can still satisfy its proof. Called once the
 * header block has ended, so the status and framing are known: a 204 with any
 * body framing, a token response that is not 2xx, and a non-2xx status under
 * either proof are all settled. */
static bool l3_proof_possible(const ni_l3_t *p)
{
    if (p->proof == NI_L3_PROOF_NO_CONTENT) {
        if (p->status != 204 || p->chunked) {
            return false;
        }
        /* A 204 may carry "Content-Length: 0" — legal and body-less. Any
         * other length announces a body a 204 cannot have. */
        return !p->content_length_ok || p->content_length == 0;
    }
    return p->status >= 200 && p->status < 300;
}

/* Scan a body slice for the token, keeping the previous tail so a token split
 * across two feeds is still found. Small and branch-simple on purpose: this
 * runs on every body byte inside a check with a hard timeout.
 *
 * In no-content mode a 204 must have no body, so any body byte at all is a
 * failure of that proof and scanning stops; token mode keeps looking. */
static void body_scan(ni_l3_t *p, const uint8_t *b, size_t n)
{
    if (n == 0) {
        return;
    }
    if (p->proof == NI_L3_PROOF_NO_CONTENT) {
        /* One byte past the headers is already more than a 204 carries. */
        p->body_bytes += (uint32_t)n;
        p->body_overflow = true;
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (p->win_len < NI_L3_TOKEN_LEN) {
            p->win[p->win_len++] = b[i];
        } else {
            memmove(p->win, p->win + 1, NI_L3_TOKEN_LEN - 1);
            p->win[NI_L3_TOKEN_LEN - 1] = b[i];
        }
        if (p->win_len == NI_L3_TOKEN_LEN &&
            memcmp(p->win, NI_L3_TOKEN, NI_L3_TOKEN_LEN) == 0) {
            p->token_seen = true;
            /* Nothing left to prove. The body byte count is no longer used for
             * completeness, so stop here rather than scan a useless suffix. */
            return;
        }
    }
    p->body_bytes += (uint32_t)n;
    if (p->body_bytes >= NI_L3_BODY_MAX) {
        /* The token decides the verdict and it lives in the first bytes of
         * the body; a body this long without it is not ours. Stop scanning
         * so an endless stream (no Content-Length, peer never closes) cannot
         * pin the check open until the caller's own budget fires. */
        p->body_overflow = true;
    }
}

/* Chunked transfer decoding, only as far as the token needs. Returns true when
 * the terminating chunk was seen (body complete). */
static bool chunk_feed(ni_l3_t *p, uint8_t c)
{
    switch (p->chunk_state) {
    case NI_L3_CH_SIZE: {
        const int d = (c >= '0' && c <= '9')   ? (c - '0')
                      : (c >= 'a' && c <= 'f') ? (c - 'a' + 10)
                      : (c >= 'A' && c <= 'F') ? (c - 'A' + 10)
                                               : -1;
        if (d >= 0) {
            p->chunk_have_digit = true;
            /* Saturate: we never index with this, only ask "is it 0?". */
            if (p->chunk_size < 0x10000000u) {
                p->chunk_size = (p->chunk_size << 4) | (uint32_t)d;
            }
            return false;
        }
        if (c == ';') {
            /* Extension follows the size; skip it to the line end. */
            p->chunk_state = NI_L3_CH_EXT;
            return false;
        }
        if (c == '\n') {
            if (!p->chunk_have_digit) {
                return false; /* blank line between chunks: keep waiting */
            }
            /* The CR of the CRLF arrives before the LF and must not be treated
             * as garbage, so the size is only acted on here, once. */
            p->chunk_have_digit = false;
            if (p->chunk_size == 0) {
                p->chunk_state = NI_L3_CH_TRAILER;
                return false;
            }
            p->chunk_state = NI_L3_CH_DATA;
            p->chunk_left = p->chunk_size;
            p->chunk_size = 0;
            return false;
        }
        if (c == '\r') {
            return false; /* the LF that ends this line follows */
        }
        p->malformed = true;
        return false;
    }
    case NI_L3_CH_EXT:
        if (c == '\n') {
            /* The extension ends here; the size digits are already counted. */
            if (!p->chunk_have_digit) {
                p->chunk_state = NI_L3_CH_SIZE; /* no size seen: keep reading */
                return false;
            }
            p->chunk_have_digit = false;
            if (p->chunk_size == 0) {
                p->chunk_state = NI_L3_CH_TRAILER;
                return false;
            }
            p->chunk_state = NI_L3_CH_DATA;
            p->chunk_left = p->chunk_size;
            p->chunk_size = 0;
        }
        /* CR, and any extension bytes (name=value), are skipped without
         * touching the state: only the LF ends the line. */
        return false;
    case NI_L3_CH_DATA:
        body_scan(p, &c, 1);
        p->chunk_left--;
        if (p->chunk_left == 0) {
            p->chunk_state = NI_L3_CH_DATA_CR;
        }
        return false;
    case NI_L3_CH_DATA_CR:
        /* CR after the payload. Tolerate a bare LF (some servers omit CR),
         * otherwise require CR then LF before the next size line. */
        if (c == '\r') {
            p->chunk_state = NI_L3_CH_DATA_LF;
        } else if (c == '\n') {
            p->chunk_state = NI_L3_CH_SIZE;
        } else {
            p->malformed = true;
        }
        return false;
    case NI_L3_CH_DATA_LF:
        if (c != '\n') {
            p->malformed = true;
            return false;
        }
        p->chunk_state = NI_L3_CH_SIZE;
        return false;
    case NI_L3_CH_TRAILER:
        /* Trailers end with a blank line; the body is complete at the first
         * CRLF pair after the last chunk, which is all the verdict needs. */
        if (c == '\n') {
            p->chunk_done = true;
            return true;
        }
        return false;
    }
    return false;
}

bool ni_l3_feed(ni_l3_t *p, const uint8_t *buf, size_t len)
{
    if (p == NULL || buf == NULL) {
        return false;
    }
    if (p->phase == NI_L3_PHASE_DONE) {
        return true;
    }

    size_t i = 0;

    /* ---- status line ------------------------------------------------- */
    while (p->phase == NI_L3_PHASE_STATUS && i < len) {
        const char c = (char)buf[i++];
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            p->header_bytes += (uint32_t)(p->line_len + 1u);
            const char *line = p->line;
            const size_t ll = p->line_len;
            p->line_len = 0;
            const char *sp = memchr(line, ' ', ll);
            if (!icase_starts(line, ll, "http/") || sp == NULL) {
                p->malformed = true;
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
            const size_t vn = (size_t)(sp - line);
            /* Only HTTP/1.x is accepted: "HTTP/0.9" has no status line, HTTP/2
             * is never what we ask for, and a captive portal's gateway that
             * answers HTTP/1.0 is fine (the token still decides validity). */
            if (vn != 8 || !icase_starts(line, vn, "http/1.")) {
                p->malformed = true;
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
            /* HTTP/1.1 NNN or HTTP/1.0 NNN: exactly three digits. */
            const char *q = sp + 1;
            const size_t rem = ll - (size_t)(q - line);
            if (rem < 3 || q[0] < '0' || q[0] > '9' || q[1] < '0' || q[1] > '9' ||
                q[2] < '0' || q[2] > '9' || (rem > 3 && q[3] != ' ')) {
                p->malformed = true;
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
            const int st = (q[0] - '0') * 100 + (q[1] - '0') * 10 + (q[2] - '0');
            if (st < 100 || st > 599) {
                p->malformed = true;
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
            p->status = st;
            p->phase = NI_L3_PHASE_HEADERS;
            break;
        }
        if (p->line_len + 1u >= NI_L3_LINE_MAX) {
            p->malformed = true;
            p->phase = NI_L3_PHASE_DONE;
            return true;
        }
        p->line[p->line_len++] = c;
    }

    /* ---- header block ------------------------------------------------ */
    while (p->phase == NI_L3_PHASE_HEADERS && i < len) {
        const char c = (char)buf[i++];
        if (p->header_bytes >= NI_L3_HEADER_MAX) {
            p->header_overflow = true;
            p->phase = NI_L3_PHASE_DONE;
            return true;
        }
        p->header_bytes++;
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            if (p->line_len == 0) {
                /* blank line: headers over. A proof that can never hold is
                 * settled here, without reading a body byte: a 204 must carry
                 * nothing, and a non-2xx status is already a failure. */
                if (!l3_proof_possible(p)) {
                    p->phase = NI_L3_PHASE_DONE;
                    return true;
                }
                p->phase = NI_L3_PHASE_BODY;
                break;
            }
            const char *h = p->line;
            const size_t hl = p->line_len;
            p->line_len = 0;
            if (icase_starts(h, hl, "transfer-encoding:")) {
                const char *v = h + 18; /* strlen("transfer-encoding:") */
                const size_t vl = hl - 18u;
                /* Lowercase search for "chunked" without a scratch buffer. */
                for (size_t z = 0; z + 7u <= vl; z++) {
                    if (lower(v[z]) == 'c' && lower(v[z + 1]) == 'h' &&
                        lower(v[z + 2]) == 'u' && lower(v[z + 3]) == 'n' &&
                        lower(v[z + 4]) == 'k' && lower(v[z + 5]) == 'e' &&
                        lower(v[z + 6]) == 'd') {
                        p->chunked = true;
                        break;
                    }
                }
            } else if (icase_starts(h, hl, "content-length:")) {
                const char *v = h + 15;
                size_t vl = hl - 15u;
                while (vl > 0 && (*v == ' ' || *v == '\t')) {
                    v++;
                    vl--;
                }
                uint32_t cl = 0;
                bool any = false;
                while (vl > 0 && *v >= '0' && *v <= '9') {
                    if (cl < 0x10000000u) {
                        cl = cl * 10u + (uint32_t)(*v - '0');
                    }
                    v++;
                    vl--;
                    any = true;
                }
                if (any) {
                    p->content_length = cl;
                    p->content_length_ok = true;
                }
            }
            continue;
        }
        if (p->line_len + 1u >= NI_L3_LINE_MAX) {
            /* A single header line longer than we keep is still bytes of a
             * header block we are not going to use; keep counting so the
             * block budget stays honest, but stop storing it. */
            p->line_len = NI_L3_LINE_MAX - 1u;
            continue;
        }
        p->line[p->line_len++] = c;
    }

    if (p->phase != NI_L3_PHASE_BODY) {
        return p->phase == NI_L3_PHASE_DONE;
    }

    /* A status that can never satisfy the proof is already settled: do not
     * read (or scan) another byte. This is what keeps a 404/502 node cheap to
     * reject, and it is the same rule l3_proof_possible() applies at the end
     * of the header block (a 204 that arrives with body framing gets here). */
    if (!l3_proof_possible(p)) {
        p->phase = NI_L3_PHASE_DONE;
        return true;
    }

    if (p->proof == NI_L3_PROOF_NO_CONTENT && i >= len) {
        /* A body-less 204 IS the whole exchange. Its header block ended and
         * nothing followed it in this buffer, so the proof holds and there is
         * nothing left to read: waiting for the peer's FIN would only add a
         * round trip (or a timeout) to every successful check. Bytes that DID
         * follow in the same buffer fall through to body_scan, which fails the
         * proof — a 204 carrying a body is exactly what we must not accept. */
        p->phase = NI_L3_PHASE_DONE;
        return true;
    }

    /* ---- body -------------------------------------------------------- */
    if (p->chunked) {
        for (; i < len; i++) {
            if (chunk_feed(p, buf[i])) {
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
            if (p->token_seen || p->malformed || p->body_overflow) {
                p->phase = NI_L3_PHASE_DONE;
                return true;
            }
        }
        return false;
    }

    if (i < len) {
        body_scan(p, buf + i, len - i);
    }
    if (p->token_seen) {
        p->phase = NI_L3_PHASE_DONE;
        return true;
    }
    if (p->body_overflow) {
        /* Enforces NI_L3_BODY_MAX in the core, not only via the caller's
         * read budget. */
        p->phase = NI_L3_PHASE_DONE;
        return true;
    }
    if (p->content_length_ok && p->body_bytes >= p->content_length) {
        /* Body fully read without the token: settled, and not a pass. */
        p->phase = NI_L3_PHASE_DONE;
        return true;
    }
    return false;
}

ni_result_t ni_l3_status_result(int status)
{
    if (status >= 200 && status < 300) {
        return NI_RESULT_OK; /* the caller still requires the token */
    }
    switch (status) {
    case 407:
        /* Proxy auth required: the *node* refused the credential. */
        return NI_RESULT_AUTH_FAILED;
    case 401:
        return NI_RESULT_REMOTE_ERROR; /* target auth, not the node's fault */
    case 403:
        /* Blocked exit or geo rule: the request reached the target through the
         * tunnel, so this is a remote answer, not proof the node is dead. */
        return NI_RESULT_REMOTE_ERROR;
    case 502:
    case 503:
    case 504:
        /* The tunnel endpoint could not reach out. A node fault (§6.3). */
        return NI_RESULT_REMOTE_ERROR;
    default:
        if (status >= 300 && status < 400) {
            /* A redirect means something answered, but not with our body: a
             * captive portal or an intercepting proxy looks exactly like this.
             * Never valid; reported as a proxy-layer failure. */
            return NI_RESULT_PROXY_ERROR;
        }
        if (status >= 500) {
            return NI_RESULT_REMOTE_ERROR;
        }
        return NI_RESULT_PROXY_ERROR;
    }
}

/* True when the body the proof needs is already in hand — i.e. when waiting
 * for more bytes could no longer change the verdict.
 *
 *   token mode     the token was seen. How many bytes followed, or whether
 *                  the tail was still streaming, no longer matters: scanning
 *                  stops at the match, so body_bytes must not be compared to
 *                  Content-Length in that case.
 *   no-content     only a 204 can satisfy this proof. Any other 2xx is
 *                  already answered by something that is not our target, so
 *                  its body is irrelevant: there is nothing to wait for. */
static bool body_complete(const ni_l3_t *p, bool peer_closed)
{
    if (p->proof == NI_L3_PROOF_NO_CONTENT) {
        /* A 204 proves nothing until its header block has ENDED: the blank
         * line is what makes it an answer rather than a half-received line.
         * Before that, the check is still waiting on the peer (TIMEOUT), not
         * holding a failed response. */
        return p->phase == NI_L3_PHASE_BODY || p->phase == NI_L3_PHASE_DONE;
    }
    if (p->token_seen) {
        return true;
    }
    if (p->chunked) {
        return p->chunk_done;
    }
    if (p->content_length_ok) {
        return p->body_bytes >= p->content_length;
    }
    /* No length information: the body ends when the peer closes. */
    return peer_closed;
}

/* True when the response proves the request went through the tunnel. */
static bool l3_proven(const ni_l3_t *p, bool peer_closed)
{
    (void)peer_closed;
    if (p->proof == NI_L3_PROOF_NO_CONTENT) {
        /* Exactly 204, no body framing, and nothing followed the header block.
         * The header block must have ENDED — a 204 line alone is not an
         * answer, and the proof is about the whole exchange being body-less.
         * The body scan sets body_overflow on the first byte past the headers,
         * so a 204 with a body never reaches here as a pass. */
        if (p->phase != NI_L3_PHASE_BODY && p->phase != NI_L3_PHASE_DONE) {
            return false;
        }
        return p->status == 204 && !p->token_seen && !p->body_overflow &&
               p->body_bytes == 0 && !p->chunked &&
               (!p->content_length_ok || p->content_length == 0);
    }
    if (p->status < 200 || p->status >= 300) {
        return false;
    }
    /* Token mode is decided by the token alone. A complete body without it is
     * a hijack's answer, never a pass; body_complete() only tells the verdict
     * whether waiting for the token is still meaningful (TIMEOUT) or not. */
    return p->token_seen;
}

bool ni_l3_is_valid(const ni_l3_t *p, bool peer_closed)
{
    if (p == NULL || p->malformed || p->header_overflow || p->body_overflow) {
        return false;
    }
    if (p->status < 200 || p->status >= 300) {
        return false;
    }
    return l3_proven(p, peer_closed);
}

ni_result_t ni_l3_verdict(const ni_l3_t *p, bool peer_closed, bool too_large)
{
    if (too_large) {
        /* We stopped reading before proof: the node was too slow, not proven
         * good or bad. Never OK. */
        return NI_RESULT_TIMEOUT;
    }
    if (p == NULL) {
        return NI_RESULT_PROTOCOL_ERROR;
    }
    if (p->header_overflow) {
        return NI_RESULT_PROTOCOL_ERROR;
    }
    if (p->malformed) {
        return NI_RESULT_PROTOCOL_ERROR;
    }
    if (p->status == 0) {
        /* Nothing that looks like a response arrived. */
        return peer_closed ? NI_RESULT_PROXY_ERROR : NI_RESULT_TIMEOUT;
    }
    if (p->status < 200 || p->status >= 300) {
        return ni_l3_status_result(p->status);
    }
    if (l3_proven(p, peer_closed)) {
        return NI_RESULT_OK;
    }
    if (p->body_overflow) {
        /* A 2xx whose body blew past NI_L3_BODY_MAX without the token (or a
         * 204 that carried a body anyway): not our body, and no amount of
         * further reading would make it ours. */
        return NI_RESULT_PROXY_ERROR;
    }
    /* A 2xx that has not established its proof yet, and the body is still
     * streaming: the tunnel is fine, the answer is just incomplete. */
    if (!body_complete(p, peer_closed) && !peer_closed) {
        return NI_RESULT_TIMEOUT;
    }
    /* Proof impossible for what did arrive: not our body. Either the tunnel
     * mangled data or something in the middle answered instead of the target. */
    return NI_RESULT_PROXY_ERROR;
}
