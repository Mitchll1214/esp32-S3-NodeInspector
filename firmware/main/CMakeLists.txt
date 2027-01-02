# ProxyInspector firmware: ESP-IDF device layer (Wi-Fi, HTTP, state runner).
# The pure-C core lives in components/proxyinsp_core and is host-testable.
idf_component_register(
    SRCS
        "app_main.c"
        "pi_config.c"
        "pi_diag.c"
        "pi_hwinfo.c"
        "pi_state.c"
        "pi_wifi.cpp"
        "pi_web.cpp"
        "pi_http_client.cpp"
        "pi_store.cpp"
        "pi_sources_api.c"
        "pi_collector.c"
        "pi_fetch.c"
        "pi_probe.c"
        "pi_tls.c"
        "pi_checker_exec.c"
        "pi_checker.c"
        "pi_cloud.c"
        "pi_enrich_task.c"
    INCLUDE_DIRS "."
    REQUIRES
        proxyinsp_core
        esp_wifi
        esp_http_server
        esp_http_client
        esp_netif
        esp_event
        nvs_flash
        esp_timer
        joltwallet__littlefs
    PRIV_REQUIRES
        heap
        # esp_flash.h -> pi_hwinfo.c (queries the real flash size at boot).
        spi_flash
        # esp_psram.h -> pi_hwinfo.c (reports the 8 MB octal PSRAM size).
        esp_psram
        # esp_app_desc.h -> pi_config.c / pi_web.cpp (firmware version in the UI).
        esp_app_format
        # esp_crt_bundle.h -> pi_http_client.cpp (TLS trust for GitHub/cloud).
        esp-tls
)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wno-unused-parameter)

# Build identity. The workflow sets PI_GIT_COMMIT for real builds; without it
# the firmware reports "unknown" instead of guessing a commit it cannot know.
if(DEFINED ENV{PI_GIT_COMMIT} AND NOT "$ENV{PI_GIT_COMMIT}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        PI_GIT_COMMIT=\"$ENV{PI_GIT_COMMIT}\")
endif()
