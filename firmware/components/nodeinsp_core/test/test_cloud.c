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
#include "ni_test.h"

#include "nodeinsp/cloud.h"

static ni_proxy_row_t mk_node(uint32_t fp, uint8_t state)
{
    ni_proxy_row_t k;
    memset(&k, 0, sizeof(k));
    k.fingerprint = fp;
    k.endpoint = 1234;
    k.kind = NI_PROTO_VLESS;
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

static ni_check_record_t mk_check(uint32_t fp, uint32_t at)
{
    ni_check_record_t c;
    memset(&c, 0, sizeof(c));
    c.fingerprint = fp;
    c.protocol = NI_PROTO_TROJAN;
    c.checked_at = at;
    c.latency_ms = 88;
    c.state = NI_CHECK_VALID;
    c.level = NI_LEVEL_L3;
    c.reach = NI_REACH_PROXY;
    c.via = NI_CHECK_VIA_DEVICE;
    snprintf(c.reason, sizeof(c.reason), "l3 ok");
    snprintf(c.checker_version, sizeof(c.checker_version), "trojan/1");
    return c;
}

static void test_ring_is_bounded(void)
{
    static ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    NI_CHECK(ni_cloud_queue_len(&q) == 0);

    for (uint32_t i = 1; i <= NI_CLOUD_QUEUE_LEN + 40; i++) {
        ni_check_record_t c = mk_check(i, 1000 + i);
        NI_CHECK(ni_cloud_queue_check(&q, &c, 1000 + i));
    }
    /* Never more than the ring: the oldest were dropped, not the newest. */
    NI_CHECK(ni_cloud_queue_len(&q) == NI_CLOUD_QUEUE_LEN);
    NI_CHECK(q.dropped == 40);
}

static void test_node_dedup(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);

    ni_proxy_row_t a = mk_node(0x1111, NI_CHECK_VALID);
    ni_cloud_queue_stats(&q, &a, 100);
    a.latency_ms = 999;
    ni_cloud_queue_stats(&q, &a, 200);
    /* Only the newest statistics for a fingerprint stay queued. */
    NI_CHECK(ni_cloud_queue_len(&q) == 1);
    NI_CHECK(q.recs[q.head].stats.latency_ms == 999);
    NI_CHECK(q.recs[q.head].queued_at == 200);

    ni_proxy_row_t b = mk_node(0x2222, NI_CHECK_VALID);
    ni_cloud_queue_stats(&q, &b, 300);
    NI_CHECK(ni_cloud_queue_len(&q) == 2);

    /* Checks are history: they are never merged away. */
    ni_check_record_t c = mk_check(0x1111, 400);
    ni_cloud_queue_check(&q, &c, 400);
    ni_cloud_queue_check(&q, &c, 401);
    NI_CHECK(ni_cloud_queue_len(&q) == 4);
    NI_CHECK(ni_cloud_queue_has(&q, NI_CLOUD_REC_CHECK));
    NI_CHECK(ni_cloud_queue_has(&q, NI_CLOUD_REC_STATS));
}

static void test_batch_size(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 10; i++) {
        ni_check_record_t c = mk_check(i, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_CHECK, 4, 1000) == 4);
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_CHECK, 100, 1000) == 10);
    /* 0 is clamped up to the minimum, never to "send nothing". */
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_CHECK, 0, 1000) == 1);
    /* No node records queued. */
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_STATS, 10, 1000) == 0);
}

static void test_backoff(void)
{
    NI_CHECK(ni_cloud_backoff_s(0) == 0);
    NI_CHECK(ni_cloud_backoff_s(1) == NI_CLOUD_BACKOFF_BASE_S);
    NI_CHECK(ni_cloud_backoff_s(2) == NI_CLOUD_BACKOFF_BASE_S * 2);
    NI_CHECK(ni_cloud_backoff_s(3) == NI_CLOUD_BACKOFF_BASE_S * 4);
    /* Ceiling: a long outage must not overflow or wait forever. */
    NI_CHECK(ni_cloud_backoff_s(20) == NI_CLOUD_BACKOFF_MAX_S);
    NI_CHECK(ni_cloud_backoff_s(255) == NI_CLOUD_BACKOFF_MAX_S);
}

static void test_retry_then_drop(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    ni_check_record_t c = mk_check(7, 100);
    ni_cloud_queue_check(&q, &c, 100);

    /* Transient: the record stays and gets an attempt counter. */
    uint32_t now = 1000;
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_CHECK, 1, false, true, now) == 0);
    NI_CHECK(ni_cloud_queue_len(&q) == 1);
    NI_CHECK(q.recs[q.head].attempts == 1);
    NI_CHECK(q.streak == 1);
    NI_CHECK(q.next_due == now + ni_cloud_backoff_s(1));
    /* Not due yet: nothing is batched during the backoff window. */
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_CHECK, 10, now + 1) == 0);
    NI_CHECK(ni_cloud_batch_size(&q, NI_CLOUD_REC_CHECK, 10, q.next_due) == 1);

    for (uint8_t i = 2; i < NI_CLOUD_MAX_ATTEMPTS; i++) {
        ni_cloud_queue_result(&q, NI_CLOUD_REC_CHECK, 1, false, true, now);
    }
    /* The last attempt exhausts the budget: the row is dropped, not retried
     * forever (a poison row must not block the queue behind it). */
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_CHECK, 1, false, true, now) == 1);
    NI_CHECK(ni_cloud_queue_len(&q) == 0);
    NI_CHECK(q.dropped == 1);
}

static void test_success_and_permanent(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 3; i++) {
        ni_proxy_row_t k = mk_node(i + 1, NI_CHECK_VALID);
        ni_cloud_queue_stats(&q, &k, 100);
    }
    /* Two sent successfully: removed, order of the rest preserved. */
    q.streak = 3;
    q.next_due = 5000;
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_STATS, 2, true, true, 1000) == 2);
    NI_CHECK(ni_cloud_queue_len(&q) == 1);
    NI_CHECK(q.recs[q.head].stats.fingerprint == 3);
    /* Success clears the backoff. */
    NI_CHECK(q.streak == 0);
    NI_CHECK(q.next_due == 0);

    ni_check_record_t c = mk_check(9, 100);
    ni_cloud_queue_check(&q, &c, 100);
    /* A 4xx rejection also removes the record: retrying it would never work. */
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_CHECK, 1, false, false, 1000) == 1);
    NI_CHECK(ni_cloud_queue_len(&q) == 1);
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_STATS, 5, true, true, 1000) == 1);

    /* Nothing queued: no result to account for. */
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_STATS, 1, true, true, 1000) == 0);
    ni_cloud_queue_result(&q, NI_CLOUD_REC_STATS, 0, true, true, 1000);
}

static void test_classify(void)
{
    NI_CHECK(ni_cloud_classify_status(200, true) == NI_CLOUD_SEND_OK);
    NI_CHECK(ni_cloud_classify_status(204, true) == NI_CLOUD_SEND_OK);
    NI_CHECK(ni_cloud_classify_status(200, false) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(408, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(425, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(429, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(500, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(503, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(0, true) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_status(400, true) == NI_CLOUD_SEND_DROP);
    NI_CHECK(ni_cloud_classify_status(401, true) == NI_CLOUD_SEND_DROP);
    NI_CHECK(ni_cloud_classify_status(404, true) == NI_CLOUD_SEND_DROP);
    NI_CHECK(ni_cloud_classify_status(422, true) == NI_CLOUD_SEND_DROP);
    NI_CHECK_STR_EQ(ni_cloud_send_name(NI_CLOUD_SEND_OK), "ok");
    NI_CHECK_STR_EQ(ni_cloud_send_name(NI_CLOUD_SEND_RETRY), "retry");
    NI_CHECK_STR_EQ(ni_cloud_send_name(NI_CLOUD_SEND_DROP), "drop");
}

static void test_encode_nodes(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    ni_proxy_row_t a = mk_node(0xabc12345, NI_CHECK_VALID);
    ni_cloud_queue_stats(&q, &a, 100);

    char buf[512];
    uint16_t sent = 0;
    const int n = ni_cloud_encode_batch(&q, NI_CLOUD_REC_STATS, 10, "ni-one",
                                        buf, sizeof(buf), &sent);
    NI_CHECK(n > 0);
    NI_CHECK(sent == 1);
    NI_CHECK((size_t)n == strlen(buf));
    NI_CHECK(strstr(buf, "{\"device\":\"ni-one\"") == buf);
    NI_CHECK(strstr(buf, "\"nodes\":") != NULL);
    NI_CHECK(strstr(buf, "\"fingerprint\":\"abc12345\"") != NULL);
    NI_CHECK(strstr(buf, "\"protocol\":\"") != NULL);
    NI_CHECK(strstr(buf, "\"state\":\"valid\"") != NULL);
    /* The braces balance: no truncated array. */
    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    NI_CHECK(depth == 0);
}

static void test_encode_checks_and_escaping(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    ni_check_record_t c = mk_check(0x0011, 500);
    /* A reason with characters JSON requires escaping must not break the
     * payload: reasons come from protocol code, but a future source may put
     * anything there. */
    snprintf(c.reason, sizeof(c.reason), "q\"x\\y");
    ni_cloud_queue_check(&q, &c, 500);

    char buf[1024];
    uint16_t sent = 0;
    const int n = ni_cloud_encode_batch(&q, NI_CLOUD_REC_CHECK, 10, "dev\"2",
                                        buf, sizeof(buf), &sent);
    NI_CHECK(n > 0);
    NI_CHECK(sent == 1);
    NI_CHECK(strstr(buf, "\\\"x\\\\y") != NULL);
    NI_CHECK(strstr(buf, "\"device\":\"dev\\\"2\"") != NULL);
    NI_CHECK(strstr(buf, "\"checks\":") != NULL);
    NI_CHECK(strstr(buf, "\"via\":\"device\"") != NULL);
    NI_CHECK(strstr(buf, "\"reach\":\"proxy\"") != NULL);
    NI_CHECK(strstr(buf, "\"level\":3") != NULL);
    /* No URI or credential in the payload: the fingerprint replaces it. */
    NI_CHECK(strstr(buf, "://") == NULL);

    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    NI_CHECK(depth == 0);
}

static void test_encode_small_buffer(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    ni_check_record_t c = mk_check(1, 100);
    ni_cloud_queue_check(&q, &c, 100);

    uint16_t sent = 99;
    char tiny[64];
    memset(tiny, 0, sizeof(tiny));
    /* Too small for even the envelope: -1 and nothing claimed as sent. */
    NI_CHECK(ni_cloud_encode_batch(&q, NI_CLOUD_REC_CHECK, 10, "d", tiny,
                                   sizeof(tiny), &sent) < 0);
    NI_CHECK(sent == 0);

    /* Just large enough for the envelope but not one record: same answer, so
     * the caller grows the buffer instead of posting an empty array. */
    char mid[160];
    sent = 99;
    NI_CHECK(ni_cloud_encode_batch(&q, NI_CLOUD_REC_CHECK, 10, "d", mid,
                                   sizeof(mid), &sent) < 0);
    NI_CHECK(sent == 0);

    /* Empty queue: nothing to send. */
    ni_cloud_queue_init(&q);
    char buf[512];
    sent = 99;
    NI_CHECK(ni_cloud_encode_batch(&q, NI_CLOUD_REC_CHECK, 10, "d", buf,
                                   sizeof(buf), &sent) < 0);
    NI_CHECK(sent == 0);
}

static void test_encode_partial_batch(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 5; i++) {
        ni_check_record_t c = mk_check(i, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    /* A buffer that fits some but not all records must report exactly how many
     * were rendered, and the caller repeats with the remainder. */
    char buf[700];
    uint16_t sent = 0;
    const int n = ni_cloud_encode_batch(&q, NI_CLOUD_REC_CHECK, 5, "d", buf,
                                        sizeof(buf), &sent);
    NI_CHECK(n > 0);
    NI_CHECK(sent >= 1);
    NI_CHECK(sent < 5);
    /* The remainder is still queued and encodable. */
    NI_CHECK(ni_cloud_queue_len(&q) == 5);
}

static void test_parse_config(void)
{
    ni_cloud_cfg_t c;

    /* A full, in-range response. */
    ni_cloud_cfg_init(&c);
    NI_CHECK(c.retest_on_fail == 0xFF);
    size_t applied = 0;
    const char *full =
        "{\"ok\":true,\"version\":17,\"config\":{\"batch_size\":100,"
        "\"check_concurrency\":2,\"check_timeout_ms\":15000,"
        "\"retest_interval_min\":30,\"batch_upload_size\":20,"
        "\"sync_interval_s\":300,\"max_retry\":3,\"retest_on_fail\":false}}";
    NI_CHECK(ni_cloud_parse_config(full, &c, &applied));
    NI_CHECK(applied == 8);
    NI_CHECK(c.version == 17);
    NI_CHECK(c.batch_size == 100);
    NI_CHECK(c.check_concurrency == 2);
    NI_CHECK(c.check_timeout_ms == 15000);
    NI_CHECK(c.retest_interval_min == 30);
    NI_CHECK(c.batch_upload_size == 20);
    NI_CHECK(c.sync_interval_s == 300);
    NI_CHECK(c.max_retry == 3);
    NI_CHECK(c.retest_on_fail == 0);

    /* Out-of-range values are clamped, never used raw: a hostile server must
     * not be able to make the device unsustainable (§12.3). */
    ni_cloud_cfg_init(&c);
    const char *wild =
        "{\"ok\":true,\"config\":{\"batch_size\":100000,"
        "\"check_concurrency\":99,\"check_timeout_ms\":1,"
        "\"retest_interval_min\":1,\"batch_upload_size\":100000,"
        "\"sync_interval_s\":99999999,\"max_retry\":99}}";
    NI_CHECK(ni_cloud_parse_config(wild, &c, &applied));
    NI_CHECK(c.batch_size == NI_BATCH_MAX);
    NI_CHECK(c.check_concurrency == NI_CLOUD_CONCURRENCY_MAX);
    NI_CHECK(c.check_timeout_ms == NI_CLOUD_TIMEOUT_MIN_MS);
    NI_CHECK(c.retest_interval_min == NI_CLOUD_RETEST_MIN_S / 60u);
    NI_CHECK(c.batch_upload_size == NI_CLOUD_UPLOAD_MAX);
    NI_CHECK(c.sync_interval_s == NI_CLOUD_SYNC_MAX_S);
    NI_CHECK(c.max_retry == NI_CLOUD_RETRY_MAX);

    /* A partial response leaves everything else alone. */
    ni_cloud_cfg_init(&c);
    NI_CHECK(ni_cloud_parse_config("{\"ok\":true,\"config\":{\"sync_interval_s\":60}}",
                                   &c, &applied));
    NI_CHECK(applied == 1);
    NI_CHECK(c.sync_interval_s == 60);
    NI_CHECK(c.batch_size == 0);
    NI_CHECK(c.check_timeout_ms == 0);
    NI_CHECK(c.retest_on_fail == 0xFF);

    /* Refusals and garbage are rejected outright, so a bad body never zeroes
     * the device's own configuration. */
    NI_CHECK(!ni_cloud_parse_config("{\"ok\":false}", &c, &applied));
    NI_CHECK(!ni_cloud_parse_config("not json at all", &c, &applied));
    NI_CHECK(!ni_cloud_parse_config("[1,2,3]", &c, &applied));
    NI_CHECK(!ni_cloud_parse_config(NULL, &c, &applied));
    NI_CHECK(!ni_cloud_parse_config("{}", NULL, &applied));
    /* Malformed JSON inside the config block is a parse failure too. */
    NI_CHECK(!ni_cloud_parse_config("{\"config\":{\"batch_size\":}}", &c, &applied));
}

static void test_parse_sources(void)
{
    ni_source_t rows[NI_MAX_SOURCES];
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
    const int n = ni_cloud_parse_sources(body, rows, NI_MAX_SOURCES);
    NI_CHECK(n == 2); /* duplicate id, bad scheme and missing url skipped */
    NI_CHECK(rows[0].source_id == 1);
    NI_CHECK(rows[0].priority == 2);
    NI_CHECK(rows[0].fetch_interval_s == 3600);
    NI_CHECK_STR_EQ(rows[0].name, "a");
    NI_CHECK(rows[1].source_id == 5);
    NI_CHECK(rows[1].enabled == false);
    /* A posted parser hint is ignored: the format is always auto-detected. */
    NI_CHECK(rows[1].parser == 0);

    /* `max` bounds the table: extra rows are dropped, not overflowed. */
    NI_CHECK(ni_cloud_parse_sources(body, rows, 1) == 1);

    /* No `sources` key at all means "leave the table alone", which the caller
     * must be able to distinguish from "the server sent an empty list". */
    NI_CHECK(ni_cloud_parse_sources("{\"ok\":true}", rows, NI_MAX_SOURCES) == -1);
    NI_CHECK(ni_cloud_parse_sources("{\"sources\":[]}", rows, NI_MAX_SOURCES) == 0);
    NI_CHECK(ni_cloud_parse_sources("garbage", rows, NI_MAX_SOURCES) == -1);
    NI_CHECK(ni_cloud_parse_sources(body, NULL, 4) == -1);
    NI_CHECK(ni_cloud_parse_sources(body, rows, 0) == -1);
}

static void test_parse_results(void)
{
    ni_cloud_result_t rows[NI_CLOUD_RESULTS_MAX];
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
    const int n = ni_cloud_parse_results(body, rows, NI_CLOUD_RESULTS_MAX);
    NI_CHECK(n == 1);
    if (n == 1) {
        NI_CHECK(rows[0].fingerprint == 5);
        NI_CHECK(rows[0].result == NI_RESULT_TIMEOUT);
        NI_CHECK(rows[0].state == (uint8_t)NI_CHECK_TIMEOUT);
        NI_CHECK(rows[0].via == (uint8_t)NI_CHECK_VIA_CLOUD);
    }

    /* A well-formed but empty list means "nothing to merge", which the caller
     * must be able to tell from a malformed body. */
    NI_CHECK(ni_cloud_parse_results("{\"results\":[]}", rows, NI_CLOUD_RESULTS_MAX) == 0);
    NI_CHECK(ni_cloud_parse_results("{\"ok\":true}", rows, NI_CLOUD_RESULTS_MAX) == -1);
    NI_CHECK(ni_cloud_parse_results("garbage", rows, NI_CLOUD_RESULTS_MAX) == -1);
    NI_CHECK(ni_cloud_parse_results(body, NULL, 4) == -1);
    NI_CHECK(ni_cloud_parse_results(body, rows, 0) == -1);

    /* A hostile/unusable state must never read as success. */
    NI_CHECK(ni_cloud_result_from_name("valid") == NI_RESULT_OK);
    NI_CHECK(ni_cloud_result_from_name("hysteria2-quic-ok") == NI_RESULT_REMOTE_ERROR);
    NI_CHECK(ni_cloud_result_from_name(NULL) == NI_RESULT_REMOTE_ERROR);
    NI_CHECK(ni_cloud_result_from_name("") == NI_RESULT_REMOTE_ERROR);
}

static void test_heartbeat(void)
{
    ni_cloud_heartbeat_t hb;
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
    const int n = ni_cloud_encode_heartbeat(&hb, buf, sizeof(buf));
    NI_CHECK(n > 0);
    NI_CHECK((size_t)n == strlen(buf));
    NI_CHECK(strstr(buf, "\"device\":\"ni\\\"one\"") != NULL);
    NI_CHECK(strstr(buf, "\"uptime_s\":3600") != NULL);
    NI_CHECK(strstr(buf, "\"rssi\":-62") != NULL);
    NI_CHECK(strstr(buf, "\"nodes_valid\":800") != NULL);
    NI_CHECK(strstr(buf, "\"cfg_version\":17") != NULL);
    /* No credential ever reaches the heartbeat. */
    NI_CHECK(strstr(buf, "token") == NULL);
    int depth = 0;
    for (const char *p = buf; *p; p++) {
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
        }
    }
    NI_CHECK(depth == 0);
    NI_CHECK(ni_cloud_encode_heartbeat(&hb, buf, 16) < 0);
    NI_CHECK(ni_cloud_encode_heartbeat(NULL, buf, sizeof(buf)) < 0);
}

static void test_batch_ready_threshold(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    /* Nothing queued: never due. */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 0, 1000) == 0);

    for (uint32_t i = 0; i < 9; i++) {
        ni_check_record_t c = mk_check(i + 1, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    /* 9 of 10: below the threshold, so no request at all. This is the quota
     * guarantee behind `batch_upload_size`. */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1000) == 0);

    ni_check_record_t c = mk_check(10, 200);
    ni_cloud_queue_check(&q, &c, 200);
    /* 10 of 10: the whole backlog goes in one request. */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1000) == 10);
    /* A threshold below the minimum is clamped up to 1, not treated as "off". */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 0, 0, 1000) == 10);

    /* Record (10, ...) does not exist, but the kinds are independent. */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_STATS, 1, 0, 1000) == 0);
}

static void test_batch_ready_interval(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 12; i++) {
        ni_check_record_t c = mk_check(i + 1, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    /* First send is not gated by the interval: there is no previous upload. */
    q.sent_once = false;
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1000) == 12);

    /* After a success at t=1000, the next one waits 60 s. */
    q.sent_once = true;
    q.last_ok = 1000;
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1000) == 0);
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1059) == 0);
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 60, 1060) == 12);
    /* 0 = no interval gate at all. */
    NI_CHECK(ni_cloud_batch_ready(&q, NI_CLOUD_REC_CHECK, 10, 0, 1001) == 12);
}

static void test_success_records_last_ok(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 10; i++) {
        ni_check_record_t c = mk_check(i + 1, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    /* Send at t = 0: `sent_once` must record the success even though the
     * timestamp is 0 (a real time, not "never"). */
    NI_CHECK(ni_cloud_queue_result(&q, NI_CLOUD_REC_CHECK, 10, true, true, 0) == 10);
    NI_CHECK(q.sent_once);
    NI_CHECK(q.last_ok == 0);
    NI_CHECK(ni_cloud_queue_len(&q) == 0);
}

static void test_encode_write(void)
{
    ni_cloud_queue_t q;
    ni_cloud_queue_init(&q);
    for (uint32_t i = 0; i < 3; i++) {
        ni_check_record_t c = mk_check(i + 1, 100 + i);
        ni_cloud_queue_check(&q, &c, 100 + i);
    }
    ni_cloud_del_t del[2];
    del[0].fingerprint = 0xabc12345u;
    del[1].before = 1729999000u;
    del[0].before = 1729999000u;
    del[1].fingerprint = 0x00110000u;

    char buf[4096];
    uint16_t sent = 0;
    const int n = ni_cloud_encode_write(&q, NI_CLOUD_REC_CHECK, 3, "ni-one", 41, del,
                                        2, buf, sizeof(buf), &sent);
    NI_CHECK(n > 0);
    NI_CHECK(sent == 3);
    /* v2 envelope: version, request seq, kind and a count that matches. */
    NI_CHECK(strstr(buf, "\"v\":2") != NULL);
    NI_CHECK(strstr(buf, "\"device\":\"ni-one\"") != NULL);
    NI_CHECK(strstr(buf, "\"seq\":41") != NULL);
    NI_CHECK(strstr(buf, "\"kind\":\"checks\"") != NULL);
    NI_CHECK(strstr(buf, "\"count\":3") != NULL);
    /* Delete list rides along in the same request. */
    NI_CHECK(strstr(buf, "\"delete\":[{\"fingerprint\":\"abc12345\",\"before\":1729999000}") != NULL);
    NI_CHECK(strstr(buf, "{\"fingerprint\":\"00110000\",\"before\":1729999000}]") != NULL);
    /* No URI, no credential: the payload carries the fingerprint only. */
    NI_CHECK(strstr(buf, "vless://") == NULL);
    NI_CHECK(strstr(buf, "password") == NULL);

    /* Without a delete list the key is simply absent. */
    const int m = ni_cloud_encode_write(&q, NI_CLOUD_REC_CHECK, 2, "ni-one", 42, NULL,
                                       0, buf, sizeof(buf), &sent);
    NI_CHECK(m > 0 && sent == 2);
    NI_CHECK(strstr(buf, "\"delete\"") == NULL);
    NI_CHECK(strstr(buf, "\"count\":2") != NULL);

    /* Nodes go through the same envelope. */
    ni_proxy_row_t k = mk_node(0xdeadbeefu, NI_CHECK_VALID);
    ni_cloud_queue_stats(&q, &k, 300);
    const int w = ni_cloud_encode_write(&q, NI_CLOUD_REC_STATS, 1, "ni-one", 43, NULL, 0,
                                        buf, sizeof(buf), &sent);
    NI_CHECK(w > 0 && sent == 1);
    NI_CHECK(strstr(buf, "\"kind\":\"nodes\"") != NULL);

    /* Buffer too small for even the envelope. */
    NI_CHECK(ni_cloud_encode_write(&q, NI_CLOUD_REC_CHECK, 100, "ni-one", 44, del, 2,
                                   buf, 128, &sent) < 0);
    NI_CHECK(sent == 0);
}

static void test_resp_ok_and_classify_response(void)
{
    /* Only an explicit `ok:true` confirms a write. */
    NI_CHECK(ni_cloud_resp_ok("{\"ok\":true,\"accepted\":10}"));
    NI_CHECK(ni_cloud_resp_ok("{ \"ok\" :  true }"));
    NI_CHECK(ni_cloud_resp_ok("{\"error\":\"\",\"ok\":true}"));
    NI_CHECK(!ni_cloud_resp_ok("{\"ok\":false,\"error\":\"bad\"}"));
    NI_CHECK(!ni_cloud_resp_ok("{\"ok\":\"true\"}"));
    NI_CHECK(!ni_cloud_resp_ok("{\"ok\":1}"));
    NI_CHECK(!ni_cloud_resp_ok("{}"));
    NI_CHECK(!ni_cloud_resp_ok(""));
    NI_CHECK(!ni_cloud_resp_ok(NULL));
    NI_CHECK(!ni_cloud_resp_ok("{\"ok\""));

    /* A 2xx only counts when the body confirms; otherwise the batch is a
     * permanent rejection (dropped) rather than silently lost or retried
     * forever. */
    NI_CHECK(ni_cloud_classify_response(200, true, "{\"ok\":true}") == NI_CLOUD_SEND_OK);
    NI_CHECK(ni_cloud_classify_response(200, true, "{\"ok\":false}") == NI_CLOUD_SEND_DROP);
    NI_CHECK(ni_cloud_classify_response(200, true, "") == NI_CLOUD_SEND_DROP);
    NI_CHECK(ni_cloud_classify_response(503, true, "{\"ok\":true}") == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_response(429, true, "{\"ok\":true}") == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_response(0, false, NULL) == NI_CLOUD_SEND_RETRY);
    NI_CHECK(ni_cloud_classify_response(400, true, "{\"ok\":true}") == NI_CLOUD_SEND_DROP);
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
    return ni_test_summary("cloud");
}
