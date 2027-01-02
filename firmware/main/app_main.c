/*
 * ProxyInspector — firmware entry point (stage 1).
 *
 * Boot order
 *   1. NVS + configuration (defaults when empty)
 *   2. hardware self-check: chip, flash, octal PSRAM, heap headroom
 *   3. state machine runner: BOOT -> IDLE, never armed without a START
 *   4. Wi-Fi (station, or setup AP on first boot)
 *   5. local web server (state / control / config)
 *
 * Nothing here starts collection or checking: the device stays in IDLE until
 * the user posts /api/control/start.
 */
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "pi_checker.h"
#include "pi_cloud.h"
#include "pi_enrich_task.h"
#include "pi_collector.h"
#include "pi_config.h"
#include "pi_diag.h"
#include "pi_fetch.h"
#include "pi_probe.h"
#include "pi_hwinfo.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_web.h"
#include "pi_wifi.h"
#include "proxyinsp/state_machine.h"

static const char *TAG = "pi_app";

void app_main(void)
{
    /* Crash forensics: print the previous boot's breadcrumb trail (present
     * only when that boot recorded marks before dying), then start recording
     * this one. RTC_NOINIT survives the panic handler's reset. */
    pi_diag_dump_marks();
    pi_diag_mark("boot");

    /* Build identity, first line of logcat on purpose: it is the only way to
     * tell which commit (and therefore which fix) an image actually contains.
     * A stale bin burned by mistake reads as the same old time right here. */
    ESP_LOGI(TAG, "build %s @%s commit %s", pi_fw_version(), pi_build_time(),
             pi_build_git());

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    pi_cfg_load();
    ESP_LOGI(TAG, "device '%s', config loaded", pi_cfg_get()->device_name);
    pi_diag_mark("cfg-loaded");

    /* LittleFS tables (sources, node stats, dedup ring, progress). A mount
     * failure is reported, not fatal: the device keeps working on RAM tables
     * and the web UI shows storage offline. */
    pi_store_init();
    /* A local (pasted) source has no fetch path, so the paste stored in a
     * previous session is fed back through the collector here; otherwise the
     * nodes it carried would vanish from the table after a reboot. The store
     * is mounted and the collector owns no task yet, so this runs inline. */
    pi_collector_ingest_local(0);
    pi_diag_mark("store-mounted");

    pi_hwinfo_t hw;
    pi_hwinfo_collect(&hw);
    pi_diag_mark("hwinfo");

    if (!pi_state_start()) {
        ESP_LOGE(TAG, "state machine failed to start");
        return;
    }

    pi_wifi_start();
    pi_diag_mark("wifi-started");
    pi_web_start();
    pi_diag_mark("web-started");
    /* Downloader scheduler: it only fetches while the state machine reports
     * RUNNING, so creating it here does not violate the IDLE contract. */
    pi_fetch_start();
    /* Source connectivity probe: a dedicated task so a dead address can never
     * block the web handler. It only runs when the operator clicks 检测. */
    if (!pi_probe_start()) {
        ESP_LOGE(TAG, "probe task failed to start");
    }
    /* Check loop: it too only claims work while the state machine is RUNNING,
     * and never while the device has no network (§6.3). */
    if (!pi_checker_start()) {
        ESP_LOGE(TAG, "checker task failed to start");
    }
    /* Cloud sync: pulls the config/source table, uploads nodes and check
     * results, sends the heartbeat. Disabled until api_base_url is set. */
    if (!pi_cloud_start()) {
        ESP_LOGE(TAG, "cloud task failed to start");
    }
    /* 二次信息更新: idle while the switch is off; once a check pass has
     * finished it looks up the exit address of every valid proxy, at most
     * 60 per minute (the service's shared limit). */
    if (!pi_enrich_start()) {
        ESP_LOGE(TAG, "enrichment task failed to start");
    }
    pi_diag_mark("tasks-started");

    /* Boot is complete: the state machine enters IDLE (unarmed). The device
     * performs no collection or checking until /api/control/start. */
    pi_state_post(PI_EV_BOOT_DONE);
    pi_diag_mark("idle-entered");

    /* app_main's 8 KB stack is pure overhead once every subsystem task is
     * running: returning into a self-delete frees it back to the heap. */
    vTaskDelete(NULL);
}
