/* Proxy enrichment: response decoding, Chinese wording, request budget.
 * See proxyinsp/enrich.h for the contract. */
#include "proxyinsp/enrich.h"

#include <stdlib.h>
#include <string.h>

#include "proxyinsp/json.h"

/* Copy with truncation. The decoded strings come from a bounded arena, but the
 * destination is smaller for several fields, so every copy is bounded here
 * rather than trusting the source. */
static void put(char *dst, size_t cap, const char *src)
{
    if (cap == 0) {
        return;
    }
    size_t n = 0;
    if (src != NULL) {
        while (n < cap - 1 && src[n] != '\0') {
            n++;
        }
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

const char *pi_enrich_state_name(pi_enrich_state_t s)
{
    switch (s) {
    case PI_ENRICH_STATE_PENDING: return "待更新";
    case PI_ENRICH_STATE_OK: return "已更新";
    case PI_ENRICH_STATE_ERROR: return "更新失败";
    }
    return "待更新";
}

const char *pi_enrich_conn_name(pi_enrich_conn_t c)
{
    switch (c) {
    case PI_ENRICH_CONN_ISP: return "住宅/宽带";
    case PI_ENRICH_CONN_HOSTING: return "机房/数据中心";
    case PI_ENRICH_CONN_BUSINESS: return "商业网络";
    case PI_ENRICH_CONN_EDUCATION: return "教育网络";
    case PI_ENRICH_CONN_UNKNOWN: break;
    }
    return "未知";
}

const char *pi_enrich_risk_name(pi_enrich_risk_t r)
{
    switch (r) {
    case PI_ENRICH_RISK_LOW: return "低";
    case PI_ENRICH_RISK_MEDIUM: return "中";
    case PI_ENRICH_RISK_HIGH: return "高";
    case PI_ENRICH_RISK_UNKNOWN: break;
    }
    return "未知";
}

bool pi_enrich_is_datacenter(const pi_enrich_info_t *e)
{
    if (e == NULL) {
        return false;
    }
    if (e->conn == PI_ENRICH_CONN_HOSTING) {
        return true;
    }
    /* connection.type is only one signal: the binary providers also flag a
     * hosting range. A known residential type wins over those flags, otherwise
     * every VPS provider that also shows up as "cloud" would be reported as a
     * datacenter even when the service says the line is residential. */
    if (e->conn == PI_ENRICH_CONN_ISP) {
        return false;
    }
    return e->datacenter;
}

pi_enrich_risk_t pi_enrich_risk_for(bool has_security, bool vpn, bool proxy,
                                    bool tor, bool threat)
{
    if (!has_security) {
        return PI_ENRICH_RISK_UNKNOWN;
    }
    /* A known tunnelling exit is the strongest signal: these addresses are on
     * public proxy/VPN lists, so a "good but anonymous" answer from this very
     * lookup is worth little. */
    if (vpn || proxy || tor) {
        return PI_ENRICH_RISK_HIGH;
    }
    if (threat) {
        return PI_ENRICH_RISK_MEDIUM;
    }
    return PI_ENRICH_RISK_LOW;
}

/* Map connection.type. Accepts the documented words plus the ones other
 * IPinfo-compatible deployments use for the same categories. */
static pi_enrich_conn_t conn_from_word(const char *w)
{
    if (w == NULL) {
        return PI_ENRICH_CONN_UNKNOWN;
    }
    static const struct {
        const char *word;
        pi_enrich_conn_t type;
    } table[] = {
        {"isp", PI_ENRICH_CONN_ISP},
        {"residential", PI_ENRICH_CONN_ISP},
        {"hosting", PI_ENRICH_CONN_HOSTING},
        {"datacenter", PI_ENRICH_CONN_HOSTING},
        {"data-center", PI_ENRICH_CONN_HOSTING},
        {"data_center", PI_ENRICH_CONN_HOSTING},
        {"business", PI_ENRICH_CONN_BUSINESS},
        {"education", PI_ENRICH_CONN_EDUCATION},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        const char *a = table[i].word;
        const char *b = w;
        /* Case-insensitive, byte by byte: the vocabulary is ASCII. */
        while (*a != '\0' && *b != '\0') {
            char ca = *a;
            char cb = *b;
            if (ca >= 'A' && ca <= 'Z') {
                ca = (char)(ca - 'A' + 'a');
            }
            if (cb >= 'A' && cb <= 'Z') {
                cb = (char)(cb - 'A' + 'a');
            }
            if (ca != cb) {
                break;
            }
            a++;
            b++;
        }
        if (*a == '\0' && *b == '\0') {
            return table[i].type;
        }
    }
    return PI_ENRICH_CONN_UNKNOWN;
}

/* Boolean member that may be true, false or absent. Absent leaves `def`. */
static bool flag(const pi_json_value_t *obj, const char *key, bool def)
{
    if (obj == NULL || obj->type != PI_JSON_OBJECT) {
        return def;
    }
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_BOOL) {
        return def;
    }
    return v->boolean;
}

/* String member of a nested object, NULL when anything is missing. */
static const char *str_of(const pi_json_value_t *obj, const char *key)
{
    if (obj == NULL || obj->type != PI_JSON_OBJECT) {
        return NULL;
    }
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_STRING) {
        return NULL;
    }
    return v->str;
}

/* Nested object member, NULL when absent or not an object. */
static const pi_json_value_t *obj_of(const pi_json_value_t *obj, const char *key)
{
    if (obj == NULL || obj->type != PI_JSON_OBJECT) {
        return NULL;
    }
    const pi_json_value_t *v = pi_json_get(obj, key);
    return (v != NULL && v->type == PI_JSON_OBJECT) ? v : NULL;
}

bool pi_enrich_parse(const char *json, size_t len, pi_enrich_info_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->state = PI_ENRICH_STATE_ERROR;
    if (json == NULL || len == 0) {
        return false;
    }

    pi_json_buf_t *buf = (pi_json_buf_t *)malloc(sizeof(*buf));
    if (buf == NULL) {
        return false;
    }
    pi_json_init(buf);
    const pi_json_value_t *root = pi_json_parse(&buf->pool, json);
    bool ok = false;
    if (root != NULL && root->type == PI_JSON_OBJECT) {
        /* An error document ({"code":"INVALID_IP","message":...}) has no
         * location: report it as a failed lookup rather than an empty success. */
        const char *err = str_of(root, "code");
        const pi_json_value_t *loc = obj_of(root, "location");
        const char *ip = str_of(root, "ip");
        if (err == NULL && (loc != NULL || ip != NULL)) {
            put(out->ip, sizeof(out->ip), ip);

            const pi_json_value_t *country = obj_of(loc, "country");
            const char *cname = str_of(country, "name");
            const char *cc = str_of(country, "code");
            /* Only the code arrived: that is still a country answer. */
            put(out->country, sizeof(out->country),
                cname != NULL ? cname : cc);
            put(out->cc, sizeof(out->cc), cc);
            put(out->city, sizeof(out->city), str_of(loc, "city"));

            const char *ctype = str_of(obj_of(root, "connection"), "type");
            out->conn = conn_from_word(ctype);

            const pi_json_value_t *sec = obj_of(root, "security");
            out->is_vpn = flag(sec, "is_vpn", false);
            out->is_proxy = flag(sec, "is_proxy", false);
            out->is_tor = flag(sec, "is_tor", false);
            out->is_threat = flag(sec, "is_threat", false);
            out->datacenter = flag(sec, "is_datacenter", false) ||
                              flag(sec, "is_cloud_provider", false);
            out->risk = pi_enrich_risk_for(sec != NULL, out->is_vpn, out->is_proxy,
                                           out->is_tor, out->is_threat);
            out->state = PI_ENRICH_STATE_OK;
            ok = true;
        }
    }
    free(buf);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Budget                                                                     */
/* ------------------------------------------------------------------------- */

void pi_enrich_budget_init(pi_enrich_budget_t *b, uint16_t limit)
{
    if (b == NULL) {
        return;
    }
    memset(b, 0, sizeof(*b));
    b->limit = limit;
}

/* Roll the window forward if a minute has passed. Also handles the clock being
 * unset (0) or stepping backwards: the window simply restarts. */
static void budget_roll(pi_enrich_budget_t *b, uint32_t now_s)
{
    if (b->window_start_s == 0u || now_s < b->window_start_s ||
        now_s - b->window_start_s >= 60u) {
        b->window_start_s = now_s;
        b->used = 0;
        return;
    }
}

uint16_t pi_enrich_budget_left(const pi_enrich_budget_t *b, uint32_t now_s)
{
    if (b == NULL || b->limit == 0u) {
        return 0xFFFFu; /* unlimited */
    }
    /* Copy, because rolling the window mutates: the query form must not. */
    pi_enrich_budget_t t = *b;
    budget_roll(&t, now_s);
    if (t.used >= t.limit) {
        return 0;
    }
    return (uint16_t)(t.limit - t.used);
}

uint32_t pi_enrich_budget_wait_s(const pi_enrich_budget_t *b, uint32_t now_s)
{
    if (b == NULL || b->limit == 0u) {
        return 0;
    }
    if (pi_enrich_budget_left(b, now_s) > 0u) {
        return 0;
    }
    /* window_start_s is within the last 60 s here, so the difference is the
     * exact wait. A clock at 0 never reaches this branch (where a full window
     * would be reported), so no special case is needed. */
    const uint32_t elapsed = now_s - b->window_start_s;
    return elapsed >= 60u ? 0u : 60u - elapsed;
}

bool pi_enrich_budget_take(pi_enrich_budget_t *b, uint32_t now_s)
{
    if (b == NULL) {
        return false;
    }
    if (b->limit == 0u) {
        return true; /* unlimited */
    }
    budget_roll(b, now_s);
    if (b->used >= b->limit) {
        return false;
    }
    b->used++;
    return true;
}
