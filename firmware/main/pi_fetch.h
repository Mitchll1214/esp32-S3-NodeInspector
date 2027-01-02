/*
 * ProxyInspector — data-source downloader (stage 2, p2_fetch).
 *
 * One task performs at most one HTTPS fetch at a time from the stored source
 * table. When a source runs (due + turn) is decided by proxyinsp_core/fetch.h
 * (host-tested); this file is the I/O half: conditional GET, bounded PSRAM
 * body, retry for transient failures only, and a persisted outcome.
 *
 * It only runs while the state machine reports RUNNING: a boot or a stop can
 * never start a download on its own (§9.1).
 */
#ifndef PI_FETCH_H
#define PI_FETCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A successfully downloaded source body, valid only during the call. */
typedef struct {
    uint16_t source_id;
    const char *data;
    size_t len;
    uint32_t hash;     /* crc32 of the body */
    uint8_t format_hint; /* pi_source_t.parser (0 = auto) */
} pi_fetch_body_t;

typedef struct {
    uint32_t runs;     /* ok + not-modified */
    uint32_t failed;
    uint32_t last_ms;
    char last_state[24]; /* "ok", "not-modified", "offline", "http_error", ... */
} pi_fetch_stats_t;

/* Create the downloader task. Runs only when the state machine is RUNNING. */
void pi_fetch_start(void);

/* 本轮（当前 run_id）还有启用的在线源没拉过吗？
 *
 * 一次「开始运行」= 一轮：每个启用的在线源在本轮被拉一次。checker 用这个
 * 回答来决定能不能自动停止运行 —— 源还没拉完就停会漏检新拉到的节点，而
 * 拉完且节点都检过之后不停止就会循环处理（现场看到的现象）。 */
bool pi_fetch_run_pending(void);

void pi_fetch_stats(pi_fetch_stats_t *out);

/* Collector hook: called once per successful download, before the body buffer
 * is freed. Defined weak here; the collector provides the real one. */
void pi_fetch_collect(const pi_fetch_body_t *body);

#ifdef __cplusplus
}
#endif

#endif /* PI_FETCH_H */
