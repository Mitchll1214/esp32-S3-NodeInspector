#include "ni_hwinfo.h"

#include <string.h>

#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_psram.h"   /* esp_psram_get_size() lives in the esp_psram component. */
#include "esp_system.h"

static const char *TAG = "ni_hwinfo";

void ni_hwinfo_collect(ni_hwinfo_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));

    esp_chip_info_t chip;
    esp_chip_info(&chip);
    out->chip_cores = chip.cores;
    out->chip_revision = chip.revision;

    uint32_t flash = 0;
    if (esp_flash_get_size(NULL, &flash) == ESP_OK) {
        out->flash_size = flash;
    }

    out->psram_size = (uint32_t)esp_psram_get_size();
    out->psram_ok = out->psram_size > 0;

    out->free_heap = (uint32_t)esp_get_free_heap_size();
    out->largest_internal = (uint32_t)heap_caps_get_largest_free_block(
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    out->free_psram = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    out->largest_psram = (uint32_t)heap_caps_get_largest_free_block(
        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);

    ESP_LOGI(TAG, "chip: %u core(s), rev %u", (unsigned)out->chip_cores,
             (unsigned)out->chip_revision);
    ESP_LOGI(TAG, "flash: %u bytes (%u MB)", (unsigned)out->flash_size,
             (unsigned)(out->flash_size / (1024u * 1024u)));
    if (out->psram_ok) {
        ESP_LOGI(TAG, "psram: %u bytes (%u MB), free %u, largest %u",
                 (unsigned)out->psram_size,
                 (unsigned)(out->psram_size / (1024u * 1024u)),
                 (unsigned)out->free_psram, (unsigned)out->largest_psram);
    } else {
        ESP_LOGE(TAG, "psram: NOT DETECTED - 8 MB PSRAM required on this board");
    }
    ESP_LOGI(TAG, "internal heap: free %u, largest block %u",
             (unsigned)out->free_heap, (unsigned)out->largest_internal);
}
