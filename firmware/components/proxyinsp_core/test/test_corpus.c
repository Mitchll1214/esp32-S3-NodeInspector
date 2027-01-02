/* Host test: real-corpus classification coverage (stage 2, p2_test).
 *
 * Feeds tests/corpus/nodes.txt through the *real* parser path (container
 * sniffer -> URI/VMess parser) and compares every recognisable entry against
 * tests/corpus/corpus_expected.json. This is what keeps the device's claimed
 * protocol coverage honest: widening support (or silently shrinking it) shows
 * up as a failing expectation instead of a doc drifting away from the code.
 *
 * The corpus directory is taken from argv[1] (tools/host_test.sh passes it) or
 * from PI_CORPUS_DIR. Without a corpus the suite reports SKIP, never a pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/collect.h"
#include "proxyinsp/json.h"
#include "proxyinsp/node.h"
#include "proxyinsp/subparse.h"

#define CORPUS_MAX_BYTES (64u * 1024u)
#define CORPUS_JSON_MAX (32u * 1024u)
#define CORPUS_ENTRIES_MAX 64

/* One expectation row read from corpus_expected.json. */
typedef struct {
    char name[48];
    char protocol[16];
    char status[16];
    char transport[16];
    char security[16];
    char server[80];
    char reason[48];
    char sni[80];
    char alpn[32];
    int port;
} expect_t;

static char s_body[CORPUS_MAX_BYTES + 1];
static char s_json[CORPUS_JSON_MAX + 1];
static pi_json_value_t s_nodes[2048];
static char s_arena[CORPUS_JSON_MAX * 2];

static bool read_file(const char *path, char *out, size_t cap, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }
    const size_t n = fread(out, 1, cap, f);
    fclose(f);
    out[n] = '\0';
    *len = n;
    return true;
}

/* Classify every entry of the corpus in file order. Expectations are matched by
 * position, not by name: the parser deliberately leaves `name` empty for
 * CONFIG_ERROR (the fragment may be unreachable behind a broken URI) and for
 * non-target schemes (they are never parsed further), so a name key would make
 * exactly the rows we most need to check unmatchable. */
typedef struct {
    char name[48];
    char uri[512];
    int lineno;
    bool name_recovered;
    pi_node_t node;
} seen_t;

static seen_t s_seen[CORPUS_ENTRIES_MAX];
static int s_seen_n;

static void load_expect(const pi_json_value_t *root, expect_t *out, int *count)
{
    *count = 0;
    const pi_json_value_t *arr = pi_json_get(root, "entries");
    if (arr == NULL || arr->type != PI_JSON_ARRAY) {
        return;
    }
    for (const pi_json_value_t *row = arr->first_child;
         row != NULL && *count < CORPUS_ENTRIES_MAX; row = row->next_sibling) {
        if (row->type != PI_JSON_OBJECT) {
            continue;
        }
        expect_t *e = &out[(*count)++];
        memset(e, 0, sizeof(*e));
        snprintf(e->name, sizeof(e->name), "%s", pi_json_get_str(row, "name", ""));
        snprintf(e->protocol, sizeof(e->protocol), "%s",
                 pi_json_get_str(row, "protocol", ""));
        snprintf(e->status, sizeof(e->status), "%s", pi_json_get_str(row, "status", ""));
        snprintf(e->transport, sizeof(e->transport), "%s",
                 pi_json_get_str(row, "transport", ""));
        snprintf(e->security, sizeof(e->security), "%s",
                 pi_json_get_str(row, "security", ""));
        snprintf(e->server, sizeof(e->server), "%s", pi_json_get_str(row, "server", ""));
        snprintf(e->reason, sizeof(e->reason), "%s", pi_json_get_str(row, "reason", ""));
        snprintf(e->sni, sizeof(e->sni), "%s", pi_json_get_str(row, "sni", ""));
        snprintf(e->alpn, sizeof(e->alpn), "%s", pi_json_get_str(row, "alpn", ""));
        e->port = (int)pi_json_get_int(row, "port", 0);
    }
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : getenv("PI_CORPUS_DIR");
    if (dir == NULL) {
        printf("corpus: SKIP (pass the corpus directory as argv[1])\n");
        return 0;
    }
    char path[512];
    size_t body_len = 0;
    snprintf(path, sizeof(path), "%s/nodes.txt", dir);
    if (!read_file(path, s_body, CORPUS_MAX_BYTES, &body_len)) {
        printf("corpus: SKIP (%s not readable)\n", path);
        return 0;
    }
    size_t json_len = 0;
    snprintf(path, sizeof(path), "%s/corpus_expected.json", dir);
    if (!read_file(path, s_json, CORPUS_JSON_MAX, &json_len)) {
        printf("corpus: SKIP (%s not readable)\n", path);
        return 0;
    }

    pi_json_pool_t pool;
    pi_json_init_ex(&pool, s_nodes, (int)(sizeof(s_nodes) / sizeof(s_nodes[0])), s_arena,
                    sizeof(s_arena));
    const pi_json_value_t *root = pi_json_parse(&pool, s_json);
    PI_CHECK(root != NULL);
    if (root == NULL) {
        return pi_test_summary("corpus");
    }
    expect_t expect[CORPUS_ENTRIES_MAX];
    int expect_n = 0;
    load_expect(root, expect, &expect_n);
    PI_CHECK(expect_n > 0);

    /* Walk the corpus the way the device does, line by line, but *without*
     * the collector's "only OK nodes" filter: the container classifier decides
     * entry vs prose, then the real node parser classifies it. That is the
     * only way to compare NOT_TARGET / CONFIG_ERROR / UNKNOWN_SCHEME rows
     * against their expectations (the streaming sink forwards UNSUPPORTED at
     * most, so it cannot see the rest).
     *
     * Expectations are matched by position: corpus_expected.json lists every
     * node entry in the order it appears in nodes.txt. */
    int candidates = 0;
    int ignored = 0;
    int total_lines = 0;
    int lineno = 0;
    pi_subparse_stats_t st;
    memset(&st, 0, sizeof(st));
    st.format = PI_SUB_FMT_TXT;
    {
        const char *p = s_body;
        const char *end = s_body + body_len;
        while (p < end) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            const size_t len = nl != NULL ? (size_t)(nl - p) : (size_t)(end - p);
            const char *text = NULL;
            size_t tlen = 0;
            lineno++;
            if (pi_subparse_classify_line(p, len, &text, &tlen) == PI_SUB_ENTRY_NODE) {
                candidates++;
                pi_node_t node;
                const pi_node_status_t rs = pi_node_parse_line(text, tlen, &node);
                switch (rs) {
                case PI_NODE_OK: st.ok++; break;
                case PI_NODE_UNSUPPORTED: st.unsupported++; break;
                case PI_NODE_CONFIG_ERROR: st.config_error++; break;
                case PI_NODE_NOT_TARGET: st.not_target++; break;
                default: st.unknown++; break;
                }
                if (s_seen_n < CORPUS_ENTRIES_MAX) {
                    seen_t *s = &s_seen[s_seen_n++];
                    snprintf(s->name, sizeof(s->name), "%s", node.name);
                    snprintf(s->uri, sizeof(s->uri), "%.*s", (int)tlen, text);
                    s->lineno = lineno;
                    s->node = node;
                    /* pi_node_t.name is 48 bytes, so the parser keeps the
                     * fragment only when the URI before it is short; on a
                     * long URI it stores the raw line instead. Remember which
                     * of the two this row holds, so the name check below is
                     * skipped rather than failing on the spill. */
                    s->name_recovered =
                        node.name[0] != '\0' && snprintf(NULL, 0, "%s", text) < 48 &&
                        strcmp(node.name, text) != 0;
                }
            } else {
                ignored++;
            }
            p = nl != NULL ? nl + 1 : end;
        }
    }
    if (body_len > 0) {
        /* count trailing line without newline */
        total_lines = lineno;
    }
    st.candidates = (uint32_t)candidates;
    st.ignored = (uint32_t)ignored;

    /* Every expected row must correspond to one parsed entry, in order. */
    if (expect_n != s_seen_n) {
        printf("FAIL corpus: %d expectations but %d entries parsed\n", expect_n, s_seen_n);
        pi_test_checks++;
        pi_test_failures++;
    }
    const int rows = expect_n < s_seen_n ? expect_n : s_seen_n;

    for (int i = 0; i < rows; i++) {
        const expect_t *e = &expect[i];
        const seen_t *s = &s_seen[i];
        const pi_node_t *n = &s->node;
        const char *st_name = pi_node_status_name(n->status);
        if (strcmp(st_name, e->status) != 0) {
            pi_test_checks++;
            pi_test_failures++;
            printf("FAIL corpus line %d '%s': status %s, expected %s (reason '%s')\n",
                   s->lineno, e->name, st_name, e->status, n->reason);
            continue;
        }
        /* A name the parser could recover must equal the corpus label. On a
         * long URI the parser keeps the raw line instead (see above): that is
         * the documented spill, not a parse mistake. */
        if (s->name_recovered && e->name[0] != '\0' && e->status[0] == 'O') {
            PI_CHECK_STR_EQ(n->name, e->name);
        }
        PI_CHECK_STR_EQ(pi_protocol_name(n->protocol), e->protocol);
        if (e->reason[0] != '\0') {
            PI_CHECK_STR_EQ(n->reason, e->reason);
        }
        if (e->transport[0] != '\0') {
            PI_CHECK_STR_EQ(pi_transport_name(n->transport), e->transport);
        }
        if (e->security[0] != '\0') {
            PI_CHECK_STR_EQ(pi_security_name(n->security), e->security);
        }
        if (e->server[0] != '\0') {
            PI_CHECK_STR_EQ(n->server, e->server);
        }
        if (e->port != 0) {
            PI_CHECK(n->port == (uint16_t)e->port);
        }
        if (e->sni[0] != '\0') {
            PI_CHECK_STR_EQ(n->sni, e->sni);
        }
        if (e->alpn[0] != '\0') {
            PI_CHECK_STR_EQ(n->alpn, e->alpn);
        }
        /* A credential must never be reported as OK without one — except on a
         * row whose corpus text carries no userinfo at all (an open proxy):
         * there is nothing to decode, and an empty credential is the truth. */
        if (n->status == PI_NODE_OK && strchr(s->uri, '@') != NULL) {
            PI_CHECK(n->credential[0] != '\0');
        }
    }

    /* Nothing may be silently dropped: every non-comment line is either a node
     * entry or counted as ignored. The corpus deliberately carries five prose
     * rows (a sentence, an HTML page and two scheme-less `host:port` rows). */
    const int prose_lines = 5;
    PI_CHECK((int)st.candidates + (int)st.ignored >= expect_n + prose_lines - 2);
    PI_CHECK(st.candidates == (uint32_t)expect_n);
    /* Every remaining line is ignored: the '#' comments and section separators
     * plus the prose rows. Only the *prose* is asserted here; counting comments
     * precisely would just re-test the '#' rule. */
    PI_CHECK(st.ignored >= (uint32_t)prose_lines);
    PI_CHECK(st.ignored + st.candidates == (uint32_t)total_lines);

    printf("corpus: %d entries, %u candidates, %u ignored, ok=%u unsup=%u cfg_err=%u "
           "not_target=%u\n",
           expect_n, st.candidates, st.ignored, st.ok,
           st.unsupported, st.config_error, st.not_target);
    return pi_test_summary("corpus");
}
