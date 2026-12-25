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
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "ni_checker.h"
#include "ni_cloud.h"
#include "ni_config.h"
#include "ni_fetch.h"
#include "ni_hwinfo.h"
#include "ni_state.h"
#include "ni_store.h"
#include "ni_web.h"
#include "ni_wifi.h"
#include "nodeinsp/state_machine.h"

static const char *TAG = "ni_app";

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    ni_cfg_load();
    ESP_LOGI(TAG, "device '%s', config loaded", ni_cfg_get()->device_name);

    /* LittleFS tables (sources, node stats, dedup ring, progress). A mount
     * failure is reported, not fatal: the device keeps working on RAM tables
     * and the web UI shows storage offline. */
    ni_store_init();

    ni_hwinfo_t hw;
    ni_hwinfo_collect(&hw);

    if (!ni_state_start()) {
        ESP_LOGE(TAG, "state machine failed to start");
        return;
    }

    ni_wifi_start();
    ni_web_start();
    /* Downloader scheduler: it only fetches while the state machine reports
     * RUNNING, so creating it here does not violate the IDLE contract. */
    ni_fetch_start();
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

    /* Boot is complete: the state machine enters IDLE (unarmed). The device
     * performs no collection or checking until /api/control/start. */
    ni_state_post(NI_EV_BOOT_DONE);

    /* app_main's 8 KB stack is pure overhead once every subsystem task is
     * running: returning into a self-delete frees it back to the heap. */
    vTaskDelete(NULL);
}
