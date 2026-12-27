# Node Inspector firmware: ESP-IDF device layer (Wi-Fi, HTTP, state runner).
# The pure-C core lives in components/nodeinsp_core and is host-testable.
idf_component_register(
    SRCS
        "app_main.c"
        "ni_config.c"
        "ni_diag.c"
        "ni_hwinfo.c"
        "ni_state.c"
        "ni_wifi.cpp"
        "ni_web.cpp"
        "ni_http_client.cpp"
        "ni_store.cpp"
        "ni_sources_api.c"
        "ni_collector.c"
        "ni_fetch.c"
        "ni_probe.c"
        "ni_tls.c"
        "ni_checker_exec.c"
        "ni_checker.c"
        "ni_cloud.c"
    INCLUDE_DIRS "."
    REQUIRES
        nodeinsp_core
        esp_wifi
        esp_http_server
        esp_http_client
        esp_netif
        esp_event
        nvs_flash
        esp_timer
        app_update
        joltwallet__littlefs
    PRIV_REQUIRES
        heap
        # esp_flash.h -> ni_hwinfo.c (queries the real flash size at boot).
        spi_flash
        # esp_psram.h -> ni_hwinfo.c (reports the 8 MB octal PSRAM size).
        esp_psram
        # esp_app_desc.h -> ni_config.c / ni_web.cpp (firmware version in the UI).
        esp_app_format
        # esp_crt_bundle.h -> ni_http_client.cpp (TLS trust for GitHub/cloud).
        esp-tls
)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wno-unused-parameter)

# Build identity. The workflow sets NI_GIT_COMMIT for real builds; without it
# the firmware reports "unknown" instead of guessing a commit it cannot know.
if(DEFINED ENV{NI_GIT_COMMIT} AND NOT "$ENV{NI_GIT_COMMIT}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        NI_GIT_COMMIT=\"$ENV{NI_GIT_COMMIT}\")
endif()
