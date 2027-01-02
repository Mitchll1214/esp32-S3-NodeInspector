/* Host test: cloud sync core (stage 4, p4).
 *
 * Contracts:
 *   - the queue never grows past its ring (an offline device cannot leak)
 *   - a newer node record supersedes the pending one (dedup), checks never merge
 *   - batching honours the configured size and the hard cap
 *   - backoff grows and stops growing at the ceiling
 *   - a transient failure keeps records, a permanent rejection drops them,
 *     and a record never survives more than MAX_ATTEMPTS sends
 *   - HTTP status classification (2xx ok / 408,425,429,5xx retry / 4xx drop)
 *   - batch payloads are valid JSON and carry no secret
 */
#include "pi_test.h"

#include "proxyinsp/cloud.h"

static pi_proxy_row_t mk_node(uint32_t fp, uint8_t state)
{
    pi_proxy_row_t k;
    memset(&k, 0, sizeof(k));
    k.fingerprint = fp;
    k.endpoint = 1234;
    k.kind = PI_PROTO_SOCKS5;
    k.first_seen = 100;
    k.last_seen = 200;
    k.last_check = 200;
    k.latency_ms = 123;
    k.success_count = 2;
    k.fail_count = 0;
    k.state = state;
    k.source_id = 1;
    k.config_crc = 0xdeadbeef;
    return k;
}

static pi_check_record_t mk_check(uint32_t fp, uint32_t at)
{
    pi_check_record_t c;
    memset(&c, 0, sizeof(c));
    c.fingerprint = fp;
    c.protocol = PI_PROTO_HTTP;
    c.checked_at = at;
    c.latency_ms = 88;
    c.state = PI_CHECK_VALID;
    c.level = PI_LEVEL_L3;
    c.reach = PI_REACH_PROXY;
    c.via = PI_CHECK_VIA_DEVICE;
    snprintf(c.reason, sizeof(c.reason), "l3 ok");
    snprintf(c.checker_version, sizeof(c.checker_version), "socks5/1");
    return c;
}

static void test_ring_is_bounded(void)
{
    static pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    PI_CHECK(pi_cloud_queue_len(&q) == 0);

    for (uint32_t i = 1; i <= PI_CLOUD_QUEUE_LEN + 40; i++) {
        pi_check_record_t c = mk_check(i, 1000 + i);
        PI_CHECK(pi_cloud_queue_check(&q, &c, 1000 + i));
    }
    /* Never more than the ring: the oldest were dropped, not the newest. */
    PI_CHECK(pi_cloud_queue_len(&q) == PI_CLOUD_QUEUE_LEN);
    PI_CHECK(q.dropped == 40);
}

static void test_node_dedup(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);

    pi_proxy_row_t a = mk_node(0x1111, PI_CHECK_VALID);
    pi_cloud_queue_stats(&q, &a, 100);
    a.latency_ms = 999;
    pi_cloud_queue_stats(&q, &a, 200);
    /* Only the newest statistics for a fingerprint stay queued. */
    PI_CHECK(pi_cloud_queue_len(&q) == 1);
    PI_CHECK(q.recs[q.head].stats.latency_ms == 999);
    PI_CHECK(q.recs[q.head].queued_at == 200);

    pi_proxy_row_t b = mk_node(0x2222, PI_CHECK_VALID);
    pi_cloud_queue_stats(&q, &b, 300);
    PI_CHECK(pi_cloud_queue_len(&q) == 2);

    /* Checks are history: they are never merged away. */
    pi_check_record_t c = mk_check(0x1111, 400);
    pi_cloud_queue_check(&q, &c, 400);
    pi_cloud_queue_check(&q, &c, 401);
    PI_CHECK(pi_cloud_queue_len(&q) == 4);
    PI_CHECK(pi_cloud_queue_has(&q, PI_CLOUD_REC_CHECK));
    PI_CHECK(pi_cloud_queue_has(&q, PI_CLOUD_REC_STATS));
}

static void test_batch_size(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 10; i++) {
        pi_check_record_t c = mk_check(i, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_CHECK, 4, 1000) == 4);
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_CHECK, 100, 1000) == 10);
    /* 0 is clamped up to the minimum, never to "send nothing". */
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_CHECK, 0, 1000) == 1);
    /* No node records queued. */
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_STATS, 10, 1000) == 0);
}

static void test_backoff(void)
{
    PI_CHECK(pi_cloud_backoff_s(0) == 0);
    PI_CHECK(pi_cloud_backoff_s(1) == PI_CLOUD_BACKOFF_BASE_S);
    PI_CHECK(pi_cloud_backoff_s(2) == PI_CLOUD_BACKOFF_BASE_S * 2);
    PI_CHECK(pi_cloud_backoff_s(3) == PI_CLOUD_BACKOFF_BASE_S * 4);
    /* Ceiling: a long outage must not overflow or wait forever. */
    PI_CHECK(pi_cloud_backoff_s(20) == PI_CLOUD_BACKOFF_MAX_S);
    PI_CHECK(pi_cloud_backoff_s(255) == PI_CLOUD_BACKOFF_MAX_S);
}

static void test_retry_then_drop(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    pi_check_record_t c = mk_check(7, 100);
    pi_cloud_queue_check(&q, &c, 100);

    /* Transient: the record stays and gets an attempt counter. */
    uint32_t now = 1000;
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_CHECK, 1, false, true, now) == 0);
    PI_CHECK(pi_cloud_queue_len(&q) == 1);
    PI_CHECK(q.recs[q.head].attempts == 1);
    PI_CHECK(q.streak == 1);
    PI_CHECK(q.next_due == now + pi_cloud_backoff_s(1));
    /* Not due yet: nothing is batched during the backoff window. */
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_CHECK, 10, now + 1) == 0);
    PI_CHECK(pi_cloud_batch_size(&q, PI_CLOUD_REC_CHECK, 10, q.next_due) == 1);

    for (uint8_t i = 2; i < PI_CLOUD_MAX_ATTEMPTS; i++) {
        pi_cloud_queue_result(&q, PI_CLOUD_REC_CHECK, 1, false, true, now);
    }
    /* The last attempt exhausts the budget: the row is dropped, not retried
     * forever (a poison row must not block the queue behind it). */
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_CHECK, 1, false, true, now) == 1);
    PI_CHECK(pi_cloud_queue_len(&q) == 0);
    PI_CHECK(q.dropped == 1);
}

static void test_success_and_permanent(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 3; i++) {
        pi_proxy_row_t k = mk_node(i + 1, PI_CHECK_VALID);
        pi_cloud_queue_stats(&q, &k, 100);
    }
    /* Two sent successfully: removed, order of the rest preserved. */
    q.streak = 3;
    q.next_due = 5000;
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_STATS, 2, true, true, 1000) == 2);
    PI_CHECK(pi_cloud_queue_len(&q) == 1);
    PI_CHECK(q.recs[q.head].stats.fingerprint == 3);
    /* Success clears the backoff. */
    PI_CHECK(q.streak == 0);
    PI_CHECK(q.next_due == 0);

    pi_check_record_t c = mk_check(9, 100);
    pi_cloud_queue_check(&q, &c, 100);
    /* A 4xx rejection also removes the record: retrying it would never work. */
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_CHECK, 1, false, false, 1000) == 1);
    PI_CHECK(pi_cloud_queue_len(&q) == 1);
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_STATS, 5, true, true, 1000) == 1);

    /* Nothing queued: no result to account for. */
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_STATS, 1, true, true, 1000) == 0);
    pi_cloud_queue_result(&q, PI_CLOUD_REC_STATS, 0, true, true, 1000);
}

static void test_classify(void)
{
    PI_CHECK(pi_cloud_classify_status(200, true) == PI_CLOUD_SEND_OK);
    PI_CHECK(pi_cloud_classify_status(204, true) == PI_CLOUD_SEND_OK);
    PI_CHECK(pi_cloud_classify_status(200, false) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(408, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(425, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(429, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(500, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(503, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(0, true) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_status(400, true) == PI_CLOUD_SEND_DROP);
    PI_CHECK(pi_cloud_classify_status(401, true) == PI_CLOUD_SEND_DROP);
    PI_CHECK(pi_cloud_classify_status(404, true) == PI_CLOUD_SEND_DROP);
    PI_CHECK(pi_cloud_classify_status(422, true) == PI_CLOUD_SEND_DROP);
    PI_CHECK_STR_EQ(pi_cloud_send_name(PI_CLOUD_SEND_OK), "ok");
    PI_CHECK_STR_EQ(pi_cloud_send_name(PI_CLOUD_SEND_RETRY), "retry");
    PI_CHECK_STR_EQ(pi_cloud_send_name(PI_CLOUD_SEND_DROP), "drop");
}

static void test_encode_nodes(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    pi_proxy_row_t a = mk_node(0xabc12345, PI_CHECK_VALID);
    pi_cloud_queue_stats(&q, &a, 100);

    char buf[512];
    uint16_t sent = 0;
    const int n = pi_cloud_encode_batch(&q, PI_CLOUD_REC_STATS, 10, "pi-one",
                                        buf, sizeof(buf), &sent);
    PI_CHECK(n > 0);
    PI_CHECK(sent == 1);
    PI_CHECK((size_t)n == strlen(buf));
    PI_CHECK(strstr(buf, "{\"device\":\"pi-one\"") == buf);
    PI_CHECK(strstr(buf, "\"nodes\":") != NULL);
    PI_CHECK(strstr(buf, "\"fingerprint\":\"abc12345\"") != NULL);
    PI_CHECK(strstr(buf, "\"protocol\":\"") != NULL);
    PI_CHECK(strstr(buf, "\"state\":\"valid\"") != NULL);
    /* The braces balance: no truncated array. */
    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    PI_CHECK(depth == 0);
}

static void test_encode_checks_and_escaping(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    pi_check_record_t c = mk_check(0x0011, 500);
    /* A reason with characters JSON requires escaping must not break the
     * payload: reasons come from protocol code, but a future source may put
     * anything there. */
    snprintf(c.reason, sizeof(c.reason), "q\"x\\y");
    pi_cloud_queue_check(&q, &c, 500);

    char buf[1024];
    uint16_t sent = 0;
    const int n = pi_cloud_encode_batch(&q, PI_CLOUD_REC_CHECK, 10, "dev\"2",
                                        buf, sizeof(buf), &sent);
    PI_CHECK(n > 0);
    PI_CHECK(sent == 1);
    PI_CHECK(strstr(buf, "\\\"x\\\\y") != NULL);
    PI_CHECK(strstr(buf, "\"device\":\"dev\\\"2\"") != NULL);
    PI_CHECK(strstr(buf, "\"checks\":") != NULL);
    PI_CHECK(strstr(buf, "\"via\":\"device\"") != NULL);
    PI_CHECK(strstr(buf, "\"reach\":\"proxy\"") != NULL);
    PI_CHECK(strstr(buf, "\"level\":3") != NULL);
    /* No URI or credential in the payload: the fingerprint replaces it. */
    PI_CHECK(strstr(buf, "://") == NULL);

    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    PI_CHECK(depth == 0);
}

static void test_encode_small_buffer(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    pi_check_record_t c = mk_check(1, 100);
    pi_cloud_queue_check(&q, &c, 100);

    uint16_t sent = 99;
    char tiny[64];
    memset(tiny, 0, sizeof(tiny));
    /* Too small for even the envelope: -1 and nothing claimed as sent. */
    PI_CHECK(pi_cloud_encode_batch(&q, PI_CLOUD_REC_CHECK, 10, "d", tiny,
                                   sizeof(tiny), &sent) < 0);
    PI_CHECK(sent == 0);

    /* Just large enough for the envelope but not one record: same answer, so
     * the caller grows the buffer instead of posting an empty array. */
    char mid[160];
    sent = 99;
    PI_CHECK(pi_cloud_encode_batch(&q, PI_CLOUD_REC_CHECK, 10, "d", mid,
                                   sizeof(mid), &sent) < 0);
    PI_CHECK(sent == 0);

    /* Empty queue: nothing to send. */
    pi_cloud_queue_init(&q);
    char buf[512];
    sent = 99;
    PI_CHECK(pi_cloud_encode_batch(&q, PI_CLOUD_REC_CHECK, 10, "d", buf,
                                   sizeof(buf), &sent) < 0);
    PI_CHECK(sent == 0);
}

static void test_encode_partial_batch(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 5; i++) {
        pi_check_record_t c = mk_check(i, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    /* A buffer that fits some but not all records must report exactly how many
     * were rendered, and the caller repeats with the remainder. */
    char buf[700];
    uint16_t sent = 0;
    const int n = pi_cloud_encode_batch(&q, PI_CLOUD_REC_CHECK, 5, "d", buf,
                                        sizeof(buf), &sent);
    PI_CHECK(n > 0);
    PI_CHECK(sent >= 1);
    PI_CHECK(sent < 5);
    /* The remainder is still queued and encodable. */
    PI_CHECK(pi_cloud_queue_len(&q) == 5);
}

static void test_parse_config(void)
{
    pi_cloud_cfg_t c;

    /* A full, in-range response. */
    pi_cloud_cfg_init(&c);
    PI_CHECK(c.retest_on_fail == 0xFF);
    size_t applied = 0;
    const char *full =
        "{\"ok\":true,\"version\":17,\"config\":{\"batch_size\":100,"
        "\"check_concurrency\":2,\"check_timeout_ms\":15000,"
        "\"retest_interval_min\":30,\"batch_upload_size\":20,"
        "\"sync_interval_s\":300,\"max_retry\":3,\"retest_on_fail\":false}}";
    PI_CHECK(pi_cloud_parse_config(full, &c, &applied));
    PI_CHECK(applied == 8);
    PI_CHECK(c.version == 17);
    PI_CHECK(c.batch_size == 100);
    PI_CHECK(c.check_concurrency == 2);
    PI_CHECK(c.check_timeout_ms == 15000);
    PI_CHECK(c.retest_interval_min == 30);
    PI_CHECK(c.batch_upload_size == 20);
    PI_CHECK(c.sync_interval_s == 300);
    PI_CHECK(c.max_retry == 3);
    PI_CHECK(c.retest_on_fail == 0);

    /* Out-of-range values are clamped, never used raw: a hostile server must
     * not be able to make the device unsustainable (§12.3). */
    pi_cloud_cfg_init(&c);
    const char *wild =
        "{\"ok\":true,\"config\":{\"batch_size\":100000,"
        "\"check_concurrency\":99,\"check_timeout_ms\":1,"
        "\"retest_interval_min\":1,\"batch_upload_size\":100000,"
        "\"sync_interval_s\":99999999,\"max_retry\":99}}";
    PI_CHECK(pi_cloud_parse_config(wild, &c, &applied));
    PI_CHECK(c.batch_size == PI_BATCH_MAX);
    PI_CHECK(c.check_concurrency == PI_CLOUD_CONCURRENCY_MAX);
    PI_CHECK(c.check_timeout_ms == PI_CLOUD_TIMEOUT_MIN_MS);
    PI_CHECK(c.retest_interval_min == PI_CLOUD_RETEST_MIN_S / 60u);
    PI_CHECK(c.batch_upload_size == PI_CLOUD_UPLOAD_MAX);
    PI_CHECK(c.sync_interval_s == PI_CLOUD_SYNC_MAX_S);
    PI_CHECK(c.max_retry == PI_CLOUD_RETRY_MAX);

    /* A partial response leaves everything else alone. */
    pi_cloud_cfg_init(&c);
    PI_CHECK(pi_cloud_parse_config("{\"ok\":true,\"config\":{\"sync_interval_s\":60}}",
                                   &c, &applied));
    PI_CHECK(applied == 1);
    PI_CHECK(c.sync_interval_s == 60);
    PI_CHECK(c.batch_size == 0);
    PI_CHECK(c.check_timeout_ms == 0);
    PI_CHECK(c.retest_on_fail == 0xFF);

    /* Refusals and garbage are rejected outright, so a bad body never zeroes
     * the device's own configuration. */
    PI_CHECK(!pi_cloud_parse_config("{\"ok\":false}", &c, &applied));
    PI_CHECK(!pi_cloud_parse_config("not json at all", &c, &applied));
    PI_CHECK(!pi_cloud_parse_config("[1,2,3]", &c, &applied));
    PI_CHECK(!pi_cloud_parse_config(NULL, &c, &applied));
    PI_CHECK(!pi_cloud_parse_config("{}", NULL, &applied));
    /* Malformed JSON inside the config block is a parse failure too. */
    PI_CHECK(!pi_cloud_parse_config("{\"config\":{\"batch_size\":}}", &c, &applied));
}

static void test_parse_sources(void)
{
    pi_source_t rows[PI_MAX_SOURCES];
    const char *body =
        "{\"ok\":true,\"sources\":["
        "{\"source_id\":1,\"name\":\"a\",\"url\":\"https://example.com/a.txt\","
        "\"type\":\"raw\",\"parser\":\"auto\",\"priority\":2,\"enabled\":true,"
        "\"fetch_interval_s\":3600,\"max_download\":262144},"
        "{\"source_id\":1,\"name\":\"dup\",\"url\":\"https://example.com/b\"},"
        "{\"source_id\":3,\"name\":\"bad\",\"url\":\"ftp://nope\"},"
        "{\"source_id\":4,\"name\":\"nocurl\"},"
        "{\"source_id\":5,\"name\":\"c\",\"url\":\"https://example.com/c\","
        "\"enabled\":false,\"parser\":\"base64\"},"
        "\"not-an-object\"]}";
    const int n = pi_cloud_parse_sources(body, rows, PI_MAX_SOURCES);
    PI_CHECK(n == 2); /* duplicate id, bad scheme and missing url skipped */
    PI_CHECK(rows[0].source_id == 1);
    PI_CHECK(rows[0].priority == 2);
    PI_CHECK(rows[0].fetch_interval_s == 3600);
    PI_CHECK_STR_EQ(rows[0].name, "a");
    PI_CHECK(rows[1].source_id == 5);
    PI_CHECK(rows[1].enabled == false);
    /* A posted parser hint is ignored: the format is always auto-detected. */
    PI_CHECK(rows[1].parser == 0);

    /* `max` bounds the table: extra rows are dropped, not overflowed. */
    PI_CHECK(pi_cloud_parse_sources(body, rows, 1) == 1);

    /* No `sources` key at all means "leave the table alone", which the caller
     * must be able to distinguish from "the server sent an empty list". */
    PI_CHECK(pi_cloud_parse_sources("{\"ok\":true}", rows, PI_MAX_SOURCES) == -1);
    PI_CHECK(pi_cloud_parse_sources("{\"sources\":[]}", rows, PI_MAX_SOURCES) == 0);
    PI_CHECK(pi_cloud_parse_sources("garbage", rows, PI_MAX_SOURCES) == -1);
    PI_CHECK(pi_cloud_parse_sources(body, NULL, 4) == -1);
    PI_CHECK(pi_cloud_parse_sources(body, rows, 0) == -1);
}

static void test_parse_results(void)
{
    pi_cloud_result_t rows[PI_CLOUD_RESULTS_MAX];
    const char *body =
        "{\"ok\":true,\"results\":["
        "{\"fingerprint\":\"00110000\",\"protocol\":\"hysteria2\","
        "\"state\":\"valid\",\"latency_ms\":210,\"reason\":\"quic handshake ok\","
        "\"checked_at\":1730000400,\"via\":\"cloud\"},"
        "{\"fingerprint\":5,\"state\":\"timeout\",\"via\":\"cloud\"},"
        "{\"fingerprint\":7,\"state\":\"valid\",\"via\":\"device\"},"
        "{\"state\":\"valid\",\"via\":\"cloud\"},"
        "\"not-an-object\"]}";
    /* The worker sends fingerprint as a hex string; the table has two usable
     * cloud rows: the device-originated one and the fingerprint-less one are
     * skipped, because merging either would double-count or misfile a verdict. */
    const int n = pi_cloud_parse_results(body, rows, PI_CLOUD_RESULTS_MAX);
    PI_CHECK(n == 1);
    if (n == 1) {
        PI_CHECK(rows[0].fingerprint == 5);
        PI_CHECK(rows[0].result == PI_RESULT_TIMEOUT);
        PI_CHECK(rows[0].state == (uint8_t)PI_CHECK_TIMEOUT);
        PI_CHECK(rows[0].via == (uint8_t)PI_CHECK_VIA_CLOUD);
    }

    /* A well-formed but empty list means "nothing to merge", which the caller
     * must be able to tell from a malformed body. */
    PI_CHECK(pi_cloud_parse_results("{\"results\":[]}", rows, PI_CLOUD_RESULTS_MAX) == 0);
    PI_CHECK(pi_cloud_parse_results("{\"ok\":true}", rows, PI_CLOUD_RESULTS_MAX) == -1);
    PI_CHECK(pi_cloud_parse_results("garbage", rows, PI_CLOUD_RESULTS_MAX) == -1);
    PI_CHECK(pi_cloud_parse_results(body, NULL, 4) == -1);
    PI_CHECK(pi_cloud_parse_results(body, rows, 0) == -1);

    /* A hostile/unusable state must never read as success. */
    PI_CHECK(pi_cloud_result_from_name("valid") == PI_RESULT_OK);
    PI_CHECK(pi_cloud_result_from_name("hysteria2-quic-ok") == PI_RESULT_REMOTE_ERROR);
    PI_CHECK(pi_cloud_result_from_name(NULL) == PI_RESULT_REMOTE_ERROR);
    PI_CHECK(pi_cloud_result_from_name("") == PI_RESULT_REMOTE_ERROR);
}

static void test_heartbeat(void)
{
    pi_cloud_heartbeat_t hb;
    memset(&hb, 0, sizeof(hb));
    hb.device = "ni\"one";
    hb.firmware = "1.0.0";
    hb.ip = "192.168.1.42";
    hb.state = "IDLE";
    hb.uptime_s = 3600;
    hb.rssi = -62;
    hb.heap_kb = 210;
    hb.nodes_total = 1234;
    hb.nodes_valid = 800;
    hb.queue = 7;
    hb.sources = 3;
    hb.cfg_version = 17;

    char buf[512];
    const int n = pi_cloud_encode_heartbeat(&hb, buf, sizeof(buf));
    PI_CHECK(n > 0);
    PI_CHECK((size_t)n == strlen(buf));
    PI_CHECK(strstr(buf, "\"device\":\"ni\\\"one\"") != NULL);
    PI_CHECK(strstr(buf, "\"uptime_s\":3600") != NULL);
    PI_CHECK(strstr(buf, "\"rssi\":-62") != NULL);
    PI_CHECK(strstr(buf, "\"nodes_valid\":800") != NULL);
    PI_CHECK(strstr(buf, "\"cfg_version\":17") != NULL);
    /* No credential ever reaches the heartbeat. */
    PI_CHECK(strstr(buf, "token") == NULL);
    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    PI_CHECK(depth == 0);
    PI_CHECK(pi_cloud_encode_heartbeat(&hb, buf, 16) < 0);
    PI_CHECK(pi_cloud_encode_heartbeat(NULL, buf, sizeof(buf)) < 0);
}

static void test_batch_ready_threshold(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    /* Nothing queued: never due. */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 0, 1000) == 0);

    for (uint32_t i = 0; i < 9; i++) {
        pi_check_record_t c = mk_check(i + 1, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    /* 9 of 10: below the threshold, so no request at all. This is the quota
     * guarantee behind `batch_upload_size`. */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1000) == 0);

    pi_check_record_t c = mk_check(10, 200);
    pi_cloud_queue_check(&q, &c, 200);
    /* 10 of 10: the whole backlog goes in one request. */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1000) == 10);
    /* A threshold below the minimum is clamped up to 1, not treated as "off". */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 0, 0, 1000) == 10);

    /* Record (10, ...) does not exist, but the kinds are independent. */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_STATS, 1, 0, 1000) == 0);
}

static void test_batch_ready_interval(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 12; i++) {
        pi_check_record_t c = mk_check(i + 1, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    /* First send is not gated by the interval: there is no previous upload. */
    q.sent_once = false;
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1000) == 12);

    /* After a success at t=1000, the next one waits 60 s. */
    q.sent_once = true;
    q.last_ok = 1000;
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1000) == 0);
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1059) == 0);
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 60, 1060) == 12);
    /* 0 = no interval gate at all. */
    PI_CHECK(pi_cloud_batch_ready(&q, PI_CLOUD_REC_CHECK, 10, 0, 1001) == 12);
}

static void test_success_records_last_ok(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 10; i++) {
        pi_check_record_t c = mk_check(i + 1, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    /* Send at t = 0: `sent_once` must record the success even though the
     * timestamp is 0 (a real time, not "never"). */
    PI_CHECK(pi_cloud_queue_result(&q, PI_CLOUD_REC_CHECK, 10, true, true, 0) == 10);
    PI_CHECK(q.sent_once);
    PI_CHECK(q.last_ok == 0);
    PI_CHECK(pi_cloud_queue_len(&q) == 0);
}

static void test_encode_write(void)
{
    pi_cloud_queue_t q;
    pi_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 3; i++) {
        pi_check_record_t c = mk_check(i + 1, 100 + i);
        pi_cloud_queue_check(&q, &c, 100 + i);
    }
    pi_cloud_del_t del[2];
    del[0].fingerprint = 0xabc12345u;
    del[1].before = 1729999000u;
    del[0].before = 1729999000u;
    del[1].fingerprint = 0x00110000u;

    char buf[4096];
    uint16_t sent = 0;
    const int n = pi_cloud_encode_write(&q, PI_CLOUD_REC_CHECK, 3, "pi-one", 41, del,
                                        2, buf, sizeof(buf), &sent);
    PI_CHECK(n > 0);
    PI_CHECK(sent == 3);
    /* v2 envelope: version, request seq, kind and a count that matches. */
    PI_CHECK(strstr(buf, "\"v\":2") != NULL);
    PI_CHECK(strstr(buf, "\"device\":\"pi-one\"") != NULL);
    PI_CHECK(strstr(buf, "\"seq\":41") != NULL);
    PI_CHECK(strstr(buf, "\"kind\":\"checks\"") != NULL);
    PI_CHECK(strstr(buf, "\"count\":3") != NULL);
    /* Delete list rides along in the same request. */
    PI_CHECK(strstr(buf, "\"delete\":[{\"fingerprint\":\"abc12345\",\"before\":1729999000}") != NULL);
    PI_CHECK(strstr(buf, "{\"fingerprint\":\"00110000\",\"before\":1729999000}]") != NULL);
    /* No URI, no credential: the payload carries the fingerprint only. */
    PI_CHECK(strstr(buf, "vless://") == NULL);
    PI_CHECK(strstr(buf, "password") == NULL);

    /* Without a delete list the key is simply absent. */
    const int m = pi_cloud_encode_write(&q, PI_CLOUD_REC_CHECK, 2, "pi-one", 42, NULL,
                                       0, buf, sizeof(buf), &sent);
    PI_CHECK(m > 0 && sent == 2);
    PI_CHECK(strstr(buf, "\"delete\"") == NULL);
    PI_CHECK(strstr(buf, "\"count\":2") != NULL);

    /* Nodes go through the same envelope. */
    pi_proxy_row_t k = mk_node(0xdeadbeefu, PI_CHECK_VALID);
    pi_cloud_queue_stats(&q, &k, 300);
    const int w = pi_cloud_encode_write(&q, PI_CLOUD_REC_STATS, 1, "pi-one", 43, NULL, 0,
                                        buf, sizeof(buf), &sent);
    PI_CHECK(w > 0 && sent == 1);
    PI_CHECK(strstr(buf, "\"kind\":\"nodes\"") != NULL);

    /* Buffer too small for even the envelope. */
    PI_CHECK(pi_cloud_encode_write(&q, PI_CLOUD_REC_CHECK, 100, "pi-one", 44, del, 2,
                                   buf, 128, &sent) < 0);
    PI_CHECK(sent == 0);
}

static void test_resp_ok_and_classify_response(void)
{
    /* Only an explicit `ok:true` confirms a write. */
    PI_CHECK(pi_cloud_resp_ok("{\"ok\":true,\"accepted\":10}"));
    PI_CHECK(pi_cloud_resp_ok("{ \"ok\" :  true }"));
    PI_CHECK(pi_cloud_resp_ok("{\"error\":\"\",\"ok\":true}"));
    PI_CHECK(!pi_cloud_resp_ok("{\"ok\":false,\"error\":\"bad\"}"));
    PI_CHECK(!pi_cloud_resp_ok("{\"ok\":\"true\"}"));
    PI_CHECK(!pi_cloud_resp_ok("{\"ok\":1}"));
    PI_CHECK(!pi_cloud_resp_ok("{}"));
    PI_CHECK(!pi_cloud_resp_ok(""));
    PI_CHECK(!pi_cloud_resp_ok(NULL));
    PI_CHECK(!pi_cloud_resp_ok("{\"ok\""));

    /* A 2xx only counts when the body confirms; otherwise the batch is a
     * permanent rejection (dropped) rather than silently lost or retried
     * forever. */
    PI_CHECK(pi_cloud_classify_response(200, true, "{\"ok\":true}") == PI_CLOUD_SEND_OK);
    PI_CHECK(pi_cloud_classify_response(200, true, "{\"ok\":false}") == PI_CLOUD_SEND_DROP);
    PI_CHECK(pi_cloud_classify_response(200, true, "") == PI_CLOUD_SEND_DROP);
    PI_CHECK(pi_cloud_classify_response(503, true, "{\"ok\":true}") == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_response(429, true, "{\"ok\":true}") == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_response(0, false, NULL) == PI_CLOUD_SEND_RETRY);
    PI_CHECK(pi_cloud_classify_response(400, true, "{\"ok\":true}") == PI_CLOUD_SEND_DROP);
}

int main(void)
{
    test_ring_is_bounded();
    test_node_dedup();
    test_batch_size();
    test_batch_ready_threshold();
    test_batch_ready_interval();
    test_success_records_last_ok();
    test_backoff();
    test_retry_then_drop();
    test_success_and_permanent();
    test_classify();
    test_encode_nodes();
    test_encode_checks_and_escaping();
    test_encode_small_buffer();
    test_encode_partial_batch();
    test_encode_write();
    test_resp_ok_and_classify_response();
    test_parse_config();
    test_parse_sources();
    test_parse_results();
    test_heartbeat();
    return pi_test_summary("cloud");
}
