/*
 * Node Inspector — Wi-Fi manager (stage 1).
 *
 * Station mode with reconnect/back-off. If no credentials are stored (first
 * boot) the device raises a setup AP (192.168.4.1) so the admin page can be
 * reached before any network exists. Credentials live in NVS only and are
 * never logged.
 *
 * Two reconnects are possible:
 *   - credentials change at runtime (web form) -> ni_wifi_apply_credentials()
 *   - the AP disappears -> esp_wifi_connect() from the disconnect handler,
 *     rate limited so a wrong password does not spin the radio.
 */
#ifndef NI_WIFI_H
#define NI_WIFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NI_WIFI_OFF = 0,
    NI_WIFI_CONNECTING,
    NI_WIFI_CONNECTED,
    NI_WIFI_AP_ONLY,
} ni_wifi_state_t;

void ni_wifi_start(void);

/* Reconfigure the station from the current ni_cfg_t (SSID/password). Called
 * after the web form saves credentials. Empty SSID drops back to the setup AP.
 * Returns false when the radio rejected the configuration. */
bool ni_wifi_apply_credentials(void);

ni_wifi_state_t ni_wifi_state(void);
const char *ni_wifi_state_name(void);
bool ni_wifi_is_connected(void);

/* True once a DHCP lease has been obtained at least once this boot. */
bool ni_wifi_ever_connected(void);
uint32_t ni_wifi_reconnects(void);

/* Current station IP as a string ("0.0.0.0" when not connected). */
const char *ni_wifi_ip(void);
int8_t ni_wifi_rssi(void);
/* Setup AP name when in AP-only mode, else "". */
const char *ni_wifi_ap_ssid(void);

#ifdef __cplusplus
}
#endif

#endif /* NI_WIFI_H */
