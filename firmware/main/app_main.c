/*
 * Node Inspector — firmware entry point (stage 1).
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
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "ni_checker.h"
#include "ni_cloud.h"
#include "ni_collector.h"
#include "ni_config.h"
#include "ni_diag.h"
#include "ni_fetch.h"
#include "ni_probe.h"
#include "ni_hwinfo.h"
#include "ni_state.h"
#include "ni_store.h"
#include "ni_web.h"
#include "ni_wifi.h"
#include "nodeinsp/state_machine.h"

static const char *TAG = "ni_app";

void app_main(void)
{
    /* Crash forensics: print the previous boot's breadcrumb trail (present
     * only when that boot recorded marks before dying), then start recording
     * this one. RTC_NOINIT survives the panic handler's reset. */
    ni_diag_dump_marks();
    ni_diag_mark("boot");

    /* Build identity, first line of logcat on purpose: it is the only way to
     * tell which commit (and therefore which fix) an image actually contains.
     * A stale bin burned by mistake reads as the same old time right here. */
    ESP_LOGI(TAG, "build %s @%s commit %s (slot %s)", ni_fw_version(),
             ni_build_time(), ni_build_git(),
             esp_ota_get_running_partition() ? esp_ota_get_running_partition()->label
                                             : "?");

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    ni_cfg_load();
    ESP_LOGI(TAG, "device '%s', config loaded", ni_cfg_get()->device_name);
    ni_diag_mark("cfg-loaded");

    /* LittleFS tables (sources, node stats, dedup ring, progress). A mount
     * failure is reported, not fatal: the device keeps working on RAM tables
     * and the web UI shows storage offline. */
    ni_store_init();
    /* A local (pasted) source has no fetch path, so the paste stored in a
     * previous session is fed back through the collector here; otherwise the
     * nodes it carried would vanish from the table after a reboot. The store
     * is mounted and the collector owns no task yet, so this runs inline. */
    ni_collector_ingest_local(0);
    ni_diag_mark("store-mounted");

    ni_hwinfo_t hw;
    ni_hwinfo_collect(&hw);
    ni_diag_mark("hwinfo");

    if (!ni_state_start()) {
        ESP_LOGE(TAG, "state machine failed to start");
        return;
    }

    ni_wifi_start();
    ni_diag_mark("wifi-started");
    ni_web_start();
    ni_diag_mark("web-started");
    /* Downloader scheduler: it only fetches while the state machine reports
     * RUNNING, so creating it here does not violate the IDLE contract. */
    ni_fetch_start();
    /* Source connectivity probe: a dedicated task so a dead address can never
     * block the web handler. It only runs when the operator clicks 检测. */
    if (!ni_probe_start()) {
        ESP_LOGE(TAG, "probe task failed to start");
    }
    /* Check loop: it too only claims work while the state machine is RUNNING,
     * and never while the device has no network (§6.3). */
    if (!ni_checker_start()) {
        ESP_LOGE(TAG, "checker task failed to start");
    }
    /* Cloud sync: pulls the config/source table, uploads nodes and check
     * results, sends the heartbeat. Disabled until api_base_url is set. */
    if (!ni_cloud_start()) {
        ESP_LOGE(TAG, "cloud task failed to start");
    }
    ni_diag_mark("tasks-started");

    /* Boot is complete: the state machine enters IDLE (unarmed). The device
     * performs no collection or checking until /api/control/start. */
    ni_state_post(NI_EV_BOOT_DONE);
    ni_diag_mark("idle-entered");

    /* app_main's 8 KB stack is pure overhead once every subsystem task is
     * running: returning into a self-delete frees it back to the heap. */
    vTaskDelete(NULL);
}
