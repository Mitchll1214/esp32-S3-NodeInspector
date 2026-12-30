#include "ni_wifi.h"

#include <stdio.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"

#include "ni_config.h"

static const char *TAG = "ni_wifi";

/* strnlen() is POSIX-only and stays undeclared under strict `-std=c11` on
 * glibc; keep a local bounded scan so the device layer builds the same way on
 * the Linux CI image as it does on the host. */
static size_t ni_strnlen_local(const char *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n] != '\0') {
        n++;
    }
    return n;
}

#define NI_SETUP_AP_PREFIX "NodeInspector-"
/* Namespace for the AP's own persistent state: the four-character suffix, and
 * the device name it was derived from so a rename is detectable. */
#define NI_AP_NS "nodeinsp_ap"
#define NI_AP_KEY_SUFFIX "sfx"
#define NI_AP_KEY_SRCNAME "srcname"
/* Fallback WPA2 password for the setup AP, used only when the admin has not
 * chosen one yet. The AP exists just to configure the device, so it must not be
 * an open network: on a first-boot board no admin password is stored yet, and
 * admin_ok() has to let unauthenticated requests through in that state, which
 * meant anyone in radio range could drive the admin UI. This default is shared
 * by every board of a batch; the admin can replace it at any time from the
 * config page (the value is stored as the AP password). */
#define NI_SETUP_AP_PASS_DEFAULT "12345678"
/* Reconnect pacing: a wrong password or an out-of-range AP must not retry in a
 * tight loop (each attempt costs radio time and logs). */
#define NI_RECONNECT_MIN_MS 2000u
#define NI_RECONNECT_MAX_MS 30000u

static ni_wifi_state_t s_state = NI_WIFI_OFF;
static volatile bool s_connected;
static char s_ip[16] = "0.0.0.0";
static char s_ap_ssid[33];
static int8_t s_rssi;
static bool s_ever_connected;
/* SNTP is started once, on the first station IP event; see sntp_start_once(). */
static bool s_sntp_started;
static uint32_t s_reconnects;
static uint32_t s_last_attempt_ms;
static uint32_t s_backoff_ms = NI_RECONNECT_MIN_MS;
static bool s_inited;
/* True once the setup AP is running. The AP stays up for the whole boot
 * (APSTA) so 192.168.4.1 remains reachable after credentials are saved. */
static bool s_ap_up;
/* The driver stays in the mode set by the last esp_wifi_set_mode(), and mode
 * changes rebuild the interfaces, so a call is only issued when the wanted
 * mode is not already in place. The flag flips only after a successful call so
 * a failed one stays retryable. WIFI_MODE_NULL would be the natural "not set
 * yet" value, but a plain flag keeps this independent of which enum members
 * the host stub happens to carry. */
static bool s_mode_set;
static wifi_mode_t s_mode;

static esp_netif_t *s_sta;
static esp_netif_t *s_ap;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void ip_to_str(const esp_ip4_addr_t *a, char *out, size_t cap)
{
    snprintf(out, cap, "%u.%u.%u.%u", (unsigned)(a->addr & 0xff),
             (unsigned)((a->addr >> 8) & 0xff), (unsigned)((a->addr >> 16) & 0xff),
             (unsigned)((a->addr >> 24) & 0xff));
}

/* Driver-driven reconnect, rate limited with exponential back-off. */
static void schedule_reconnect(void);
/* Wall-clock sync, started once on the first station IP event (defined after
 * the event handler; a forward declaration keeps C11 happy about the call
 * inside on_wifi_event). */
static void sntp_start_once(void);

static void schedule_reconnect(void)
{
    if (s_state == NI_WIFI_AP_ONLY || !s_inited) {
        return;
    }
    const uint32_t t = now_ms();
    if (t - s_last_attempt_ms < s_backoff_ms) {
        return;
    }
    s_last_attempt_ms = t;
    s_reconnects++;
    if (s_backoff_ms < NI_RECONNECT_MAX_MS) {
        s_backoff_ms *= 2;
        if (s_backoff_ms > NI_RECONNECT_MAX_MS) {
            s_backoff_ms = NI_RECONNECT_MAX_MS;
        }
    }
    esp_wifi_connect();
}

/* Scan state (web "扫描" button).
 *
 * esp_wifi_scan_start() with blocking=false is asynchronous: the driver posts
 * WIFI_EVENT_SCAN_DONE when it is finished. s_scan_done records that event so
 * the poller in ni_wifi_scan_collect() can tell "still scanning" from
 * "finished". They are declared up here because on_wifi_event() below has to
 * consult s_scan_running before the scan section defines its helpers.
 *
 * s_scan_sta_bootstrapped is true when the station interface was started for
 * the duration of a scan because no station credentials exist yet; it is torn
 * down again once the results are collected.
 *
 * s_scan_running is only cleared once the result has been collected, so a
 * previous scan that was never collected would block every later one.
 * NI_SCAN_STALE_MS retires such a scan instead of refusing the next click. */
static volatile bool s_scan_done;
static volatile bool s_scan_running;
static bool s_scan_sta_bootstrapped;
static uint32_t s_scan_started_ms;
#define NI_SCAN_STALE_MS 20000u

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_SCAN_DONE:
            ni_wifi_scan_done_from_event();
            break;
        case WIFI_EVENT_STA_START:
            /* The station interface can be started purely to run a scan (see
             * scan_prepare_station). Connecting to the placeholder SSID then
             * would tear the setup AP down with a bogus credential retry. */
            if (s_scan_running) {
                break;
            }
            s_state = NI_WIFI_CONNECTING;
            s_last_attempt_ms = now_ms();
            esp_wifi_connect();
            break;
        case WIFI_EVENT_STA_DISCONNECTED: {
            s_connected = false;
            strcpy(s_ip, "0.0.0.0");
            if (s_scan_running) {
                /* Bootstrap station for a scan: disconnects are expected
                 * and must not drive the reconnect back-off. */
                break;
            }
            if (s_state != NI_WIFI_AP_ONLY) {
                s_state = NI_WIFI_CONNECTING;
            }
            /* Do not log the reason code of every attempt: a wrong password
             * would flood the ring buffer and hide real faults. */
            schedule_reconnect();
            break;
        }
        default:
            break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *ev = (const ip_event_got_ip_t *)data;
        ip_to_str(&ev->ip_info.ip, s_ip, sizeof(s_ip));
        s_connected = true;
        s_ever_connected = true;
        s_backoff_ms = NI_RECONNECT_MIN_MS;
        s_state = NI_WIFI_CONNECTED;
        ESP_LOGI(TAG, "station connected, IP %s", s_ip);
        sntp_start_once();
    }
}

/* Wall-clock time: cloud uploads stamp checked_at with it and the web UI shows
 * it. Started once, on the first IP event; esp_netif_sntp stops itself after
 * one successful sync (stop_on_signal handling below), and re-syncs happen
 * through esp_sntp's periodic default until then — good enough for a device
 * that is online most of the time. */
static void sntp_start_once(void)
{
    if (s_sntp_started) {
        return;
    }
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    cfg.sync_cb = NULL;
    const esp_err_t err = esp_netif_sntp_init(&cfg);
    if (err == ESP_OK) {
        s_sntp_started = true;
        ESP_LOGI(TAG, "SNTP started (pool.ntp.org)");
    } else if (err != ESP_ERR_INVALID_STATE) {
        /* INVALID_STATE just means it is already running — fine. */
        ESP_LOGW(TAG, "SNTP init failed: %s", esp_err_to_name(err));
    }
}

/* Derive a stable four-character suffix from a device name. FNV-1a: tiny,
 * dependency-free, and changes when the name changes, which is what makes the
 * network follow the "设备名" the operator typed in the admin UI. */
static uint32_t name_seed(const char *name)
{
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        h ^= (uint32_t)(*p);
        h *= 16777619u;
    }
    return h;
}

/* Base-36, four characters: NodeInspector-0Z9K. Shorter than hex's 4 digits
 * but far less collision-prone for names of similar shape, and still safe in
 * an SSID (no punctuation).
 */
static void suffix36(uint32_t v, char *out, size_t cap)
{
    static const char alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (cap < 5) {
        if (cap > 0) {
            out[0] = '\0';
        }
        return;
    }
    const uint32_t mod = 36u * 36u * 36u * 36u;
    uint32_t n = v % mod;
    out[0] = alpha[n / (36u * 36u * 36u)];
    out[1] = alpha[(n / (36u * 36u)) % 36u];
    out[2] = alpha[(n / 36u) % 36u];
    out[3] = alpha[n % 36u];
    out[4] = '\0';
}

/* The four characters that follow "NodeInspector-".
 *
 * Requirements, in order: (1) the same on every boot, (2) the same after a
 * reboot with the same device name, (3) derived from the device name so a
 * rename changes it, (4) never re-randomised per boot — an earlier build
 * seeded this from esp_timer_get_time(), which gave one board a new network
 * name every reset (NodeInspector-392A, -352A, -41D1, ...), and a saved phone
 * profile then had nothing to attach to.
 */
static void ap_suffix(char *out, size_t cap)
{
    char want[5];
    const ni_cfg_t *cfg = ni_cfg_get();
    suffix36(name_seed(cfg->device_name), want, sizeof(want));

    char stored[5] = {0};
    char stored_src[33] = {0};
    nvs_handle_t h;
    if (nvs_open(NI_AP_NS, NVS_READWRITE, &h) == ESP_OK) {
        size_t len = sizeof(stored);
        esp_err_t e1 = nvs_get_str(h, NI_AP_KEY_SUFFIX, stored, &len);
        size_t slen = sizeof(stored_src);
        esp_err_t e2 = nvs_get_str(h, NI_AP_KEY_SRCNAME, stored_src, &slen);
        /* A stored suffix is only valid while the device name it came from is
         * still the configured one: that way a reboot keeps the network and a
         * rename visibly renames it. */
        const bool valid = (e1 == ESP_OK && e2 == ESP_OK && strlen(stored) == 4 &&
                            strcmp(stored_src, cfg->device_name) == 0);
        if (valid) {
            nvs_close(h);
            snprintf(out, cap, "%s", stored);
            return;
        }
        nvs_set_str(h, NI_AP_KEY_SUFFIX, want);
        nvs_set_str(h, NI_AP_KEY_SRCNAME, cfg->device_name);
        nvs_commit(h);
        nvs_close(h);
    }
    snprintf(out, cap, "%s", want);
}

/* Bring the setup AP up (or keep it up) alongside the station interface.
 *
 * The AP stays enabled for the whole boot, including after credentials are
 * saved: that is what makes 192.168.4.1 reachable at any moment, and it is the
 * only way back in when the stored SSID/password turn out to be wrong. A pure
 * STA switch would drop the phone mid-save and leave the device unreachable
 * until the next serial-flash. */
static bool start_setup_ap(void)
{
    /* Recomputed on every call so a device rename applies immediately; the
     * suffix itself is stable, so the common case rewrites the same string. */
    char sfx[5];
    ap_suffix(sfx, sizeof(sfx));
    snprintf(s_ap_ssid, sizeof(s_ap_ssid), NI_SETUP_AP_PREFIX "%s", sfx);

    wifi_config_t ap;
    memset(&ap, 0, sizeof(ap));
    size_t n = ni_strnlen_local(s_ap_ssid, sizeof(ap.ap.ssid) - 1);
    memcpy(ap.ap.ssid, s_ap_ssid, n);
    ap.ap.ssid_len = (uint8_t)n;
    ap.ap.channel = 1;
    /* One client is all an administrator needs, and a closed door is worth
     * more than the convenience of a second phone: with the AP reachable for
     * the whole boot (see above) an open mesh of four sessions would be four
     * ways to drive the admin UI. */
    ap.ap.max_connection = 1;
    /* WPA2, not open. An open setup AP let anyone in radio range reach the
     * admin UI on a first-boot device, where admin_ok() has to let
     * unauthenticated requests through because no password is stored yet.
     * The password is the admin's own when one is set (so changing it from the
     * config page also re-keys the AP), and the shared batch default otherwise.
     * See NI_SETUP_AP_PASS_DEFAULT. */
    ap.ap.authmode = WIFI_AUTH_WPA2_PSK;
    const ni_cfg_t *cfg = ni_cfg_get();
    const char *ap_pass =
        cfg->admin_pass[0] != '\0' ? cfg->admin_pass : NI_SETUP_AP_PASS_DEFAULT;
    /* admin_pass is char[65] and the default "12345678", so a copy into the
     * 64-byte WPA2 key field (whose NUL terminator is optional) can never
     * truncate — but the compiler cannot see through the ternary and folds the
     * 65-byte worst case into -Werror=format-truncation. Use a bounded memcpy
     * of the strnlen result instead: same bytes, copy bounded by the key size,
     * and no truncation warning to suppress. */
    size_t pass_len = ni_strnlen_local(ap_pass, sizeof(ap.ap.password) - 1);
    memcpy(ap.ap.password, ap_pass, pass_len);
    ap.ap.password[pass_len] = '\0';

    /* APSTA, always: the station interface must stay alive next to the AP so
     * credentials saved through the setup page connect without a reboot.
     *
     * This used to be gated on !s_inited, which ni_wifi_start() sets before it
     * calls here — so the mode was never issued at all and the driver stayed in
     * its default STA mode. Gate on the recorded mode instead: a redundant
     * set_mode() while the radio is up rebuilds the station interface and tears
     * down the connection ni_wifi_apply_credentials() is about to re-establish,
     * which is what once made "save credentials" drop the AP and the station
     * together. A matching s_mode makes this a no-op. */
    if (!s_mode_set || s_mode != WIFI_MODE_APSTA) {
        const esp_err_t mode_err = esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (mode_err != ESP_OK) {
            ESP_LOGE(TAG, "cannot switch to APSTA mode: %s (%d)",
                     esp_err_to_name(mode_err), (int)mode_err);
            return false;
        }
        s_mode = WIFI_MODE_APSTA;
        s_mode_set = true;
    }
    if (esp_wifi_set_config(WIFI_IF_AP, &ap) != ESP_OK) {
        ESP_LOGE(TAG, "cannot apply setup AP config");
        return false;
    }
    const char *what = s_ap_up ? "setup AP kept" : "setup AP up";
    s_ap_up = true;
    (void)what;
    ESP_LOGI(TAG, "%s '%s' at 192.168.4.1", what, s_ap_ssid);
    return true;
}

/* Start (or restart) a station connection attempt.
 *
 * esp_wifi_connect() fails with ESP_ERR_WIFI_STATE when the driver is not in
 * STARTED state yet — which is exactly what happens right after
 * esp_wifi_set_mode() rebuilds the interface. Swallowing that error used to
 * leave the device stuck in CONNECTING with no retry, because no
 * STA_DISCONNECTED event ever arrives to trigger the back-off. Failing here is
 * therefore reported to the caller, which falls back to the same back-off as
 * an ordinary disconnect. */
static bool sta_connect(void)
{
    const esp_err_t err = esp_wifi_connect();
    if (err == ESP_OK) {
        return true;
    }
    if (err == ESP_ERR_WIFI_STATE) {
        /* Interface still coming up: the STA_START event will connect. */
        ESP_LOGD(TAG, "connect deferred until the station starts");
        return true;
    }
    ESP_LOGW(TAG, "connect failed: %s", esp_err_to_name(err));
    return false;
}

static esp_err_t apply_sta_config(const ni_cfg_t *cfg)
{
    wifi_config_t sta;
    memset(&sta, 0, sizeof(sta));
    size_t slen = ni_strnlen_local(cfg->wifi_ssid, sizeof(sta.sta.ssid) - 1);
    size_t plen = ni_strnlen_local(cfg->wifi_pass, sizeof(sta.sta.password) - 1);
    memcpy(sta.sta.ssid, cfg->wifi_ssid, slen);
    memcpy(sta.sta.password, cfg->wifi_pass, plen);
    sta.sta.threshold.authmode = plen ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.pmf_cfg.required = false;
    return esp_wifi_set_config(WIFI_IF_STA, &sta);
}

void ni_wifi_start(void)
{
    esp_err_t err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "netif init failed: %s", esp_err_to_name(err));
        return;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "event loop init failed: %s", esp_err_to_name(err));
        return;
    }
    if (s_sta == NULL) {
        s_sta = esp_netif_create_default_wifi_sta();
    }

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&init_cfg) != ESP_OK) {
        ESP_LOGE(TAG, "wifi init failed");
        return;
    }
    esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &on_wifi_event,
                                        NULL, NULL);
    esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &on_wifi_event,
                                        NULL, NULL);
    /* Low latency matters for proxy checks: keep the radio awake. */
    esp_wifi_set_ps(WIFI_PS_NONE);
    s_inited = true;

    const ni_cfg_t *cfg = ni_cfg_get();
    if (s_ap == NULL) {
        s_ap = esp_netif_create_default_wifi_ap();
    }
    /* APSTA from the very first boot whether or not credentials exist: the
     * setup AP must stay reachable at 192.168.4.1 for the whole session. */
    const bool ap_ok = start_setup_ap();

    if (cfg->wifi_ssid[0] == '\0') {
        s_state = NI_WIFI_AP_ONLY;
        esp_wifi_start();
        if (!ap_ok) {
            ESP_LOGE(TAG, "no credentials and no setup AP: device unreachable");
        }
        return;
    }

    s_state = NI_WIFI_CONNECTING;
    if (apply_sta_config(cfg) != ESP_OK) {
        ESP_LOGE(TAG, "station config rejected");
    }
    esp_wifi_start();
    /* The SSID is printed so a user can see which network the device picked;
     * the password never is. */
    ESP_LOGI(TAG, "connecting to '%s'", cfg->wifi_ssid);
    if (!ap_ok) {
        ESP_LOGW(TAG, "station-only mode: 192.168.4.1 is not available");
    }
}

bool ni_wifi_apply_credentials(void)
{
    if (!s_inited) {
        return false;
    }
    const ni_cfg_t *cfg = ni_cfg_get();
    if (cfg->wifi_ssid[0] == '\0') {
        /* Credentials cleared: no station attempts, setup AP stays up. */
        s_connected = false;
        strcpy(s_ip, "0.0.0.0");
        if (s_ap == NULL) {
            s_ap = esp_netif_create_default_wifi_ap();
        }
        if (!start_setup_ap()) {
            return false;
        }
        s_state = NI_WIFI_AP_ONLY;
        return true;
    }

    /* Never drop the AP here. Switching to WIFI_MODE_STA would tear the AP
     * down, kick the phone off mid-save, and — when the stored credentials are
     * wrong — leave 192.168.4.1 permanently unreachable. Keeping APSTA means
     * the setup page stays one tap away no matter how the join goes.
     * start_setup_ap() is idempotent: it re-applies the AP config and keeps
     * the same mode, so a station-only boot is upgraded to APSTA too. */
    if (!start_setup_ap()) {
        ESP_LOGW(TAG, "setup AP unavailable; continuing station-only");
    }
    if (apply_sta_config(cfg) != ESP_OK) {
        ESP_LOGE(TAG, "station config rejected");
        return false;
    }
    s_connected = false;
    strcpy(s_ip, "0.0.0.0");
    s_state = NI_WIFI_CONNECTING;
    s_backoff_ms = NI_RECONNECT_MIN_MS;
    s_last_attempt_ms = 0;
    esp_wifi_disconnect();
    if (!sta_connect()) {
        /* No STA_DISCONNECTED will arrive to drive the back-off, so arm it
         * here: the next event or tick retries instead of hanging. */
        s_last_attempt_ms = 0;
        s_state = NI_WIFI_CONNECTING;
    }
    ESP_LOGI(TAG, "station credentials updated, connecting to '%s'", cfg->wifi_ssid);
    return true;
}

ni_wifi_state_t ni_wifi_state(void)
{
    return s_state;
}

const char *ni_wifi_state_name(void)
{
    switch (s_state) {
    case NI_WIFI_OFF: return "off";
    case NI_WIFI_CONNECTING: return "connecting";
    case NI_WIFI_CONNECTED: return "connected";
    case NI_WIFI_AP_ONLY: return "ap";
    default: return "?";
    }
}

bool ni_wifi_is_connected(void)
{
    return s_connected;
}

bool ni_wifi_ever_connected(void)
{
    return s_ever_connected;
}

uint32_t ni_wifi_reconnects(void)
{
    return s_reconnects;
}

const char *ni_wifi_ip(void)
{
    return s_ip;
}

int8_t ni_wifi_rssi(void)
{
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        s_rssi = ap.rssi;
    }
    return s_rssi;
}

const char *ni_wifi_ap_ssid(void)
{
    return s_state == NI_WIFI_AP_ONLY ? s_ap_ssid : "";
}

/* The driver reports the joined AP even while a reconnect is pending, so this
 * answers "which network is it on" rather than "which was configured". */
const char *ni_wifi_sta_ssid(void)
{
    static char sta_ssid[33];
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) {
        return "";
    }
    snprintf(sta_ssid, sizeof(sta_ssid), "%s", (const char *)ap.ssid);
    return sta_ssid;
}

/* ------------------------------------------------------------------------- */
/* Active scan (web "扫描" button)                                            */
/* ------------------------------------------------------------------------- */

/* The IDF driver refuses to scan when the station interface was never
 * started, and with no credentials stored that is exactly the state the
 * device boots into. A scan is a read-only operation, so start the station
 * just long enough to run it; on_wifi_event() must not try to connect while
 * we are doing this (see the s_scan_running check there).
 *
 * Every failure returns its own driver error. The first version collapsed all
 * of them into ESP_FAIL, which surfaced on the web as a bare 409 "ESP_FAIL"
 * and sent us looking at the route table while the radio was the problem. */
static esp_err_t scan_prepare_station(void)
{
    if (s_state != NI_WIFI_AP_ONLY) {
        return ESP_OK; /* station already configured and running */
    }
    wifi_config_t sta;
    memset(&sta, 0, sizeof(sta));
    /* A placeholder SSID is required by the driver; nothing is ever joined
     * because the auto-connect on STA_START is suppressed. */
    snprintf((char *)sta.sta.ssid, sizeof(sta.sta.ssid), "ni-scan");
    if (!s_mode_set || s_mode != WIFI_MODE_APSTA) {
        const esp_err_t mode_err = esp_wifi_set_mode(WIFI_MODE_APSTA);
        if (mode_err != ESP_OK) {
            ESP_LOGW(TAG, "scan: cannot switch to APSTA: %s (%d)",
                     esp_err_to_name(mode_err), (int)mode_err);
            return mode_err;
        }
        s_mode = WIFI_MODE_APSTA;
        s_mode_set = true;
    }
    const esp_err_t cfg_err = esp_wifi_set_config(WIFI_IF_STA, &sta);
    if (cfg_err != ESP_OK) {
        ESP_LOGW(TAG, "scan: cannot set placeholder station config: %s (%d)",
                 esp_err_to_name(cfg_err), (int)cfg_err);
        return cfg_err;
    }
    /* The radio is already up whenever the setup AP is serving this request,
     * and esp_wifi_start() then reports that it was already started instead of
     * ESP_OK. Treating any non-zero answer as a failure aborted every scan on a
     * device that boots with no credentials — the only state this branch runs
     * in. Only a hard failure should stop the scan, so the "already started"
     * case is recognised by name where the header provides it and otherwise
     * ignored, because by this point the station config was accepted and the
     * driver is up either way. */
    const esp_err_t rc = esp_wifi_start();
    if (rc != ESP_OK && rc != ESP_ERR_WIFI_CONN
#ifdef ESP_ERR_WIFI_START
        && rc != ESP_ERR_WIFI_START
#endif
    ) {
        ESP_LOGW(TAG, "scan: cannot start the station: %s (%d)",
                 esp_err_to_name(rc), (int)rc);
        return rc;
    }
    s_scan_sta_bootstrapped = true;
    return ESP_OK;
}

static void scan_release_station(void)
{
    if (!s_scan_sta_bootstrapped) {
        return;
    }
    s_scan_sta_bootstrapped = false;
    /* Back to a zero station config: the driver stops joining and the
     * setup AP is untouched throughout. */
    wifi_config_t empty;
    memset(&empty, 0, sizeof(empty));
    esp_wifi_set_config(WIFI_IF_STA, &empty);
}

bool ni_wifi_scan_start(const char **err)
{
    if (err != NULL) {
        *err = NULL;
    }
    if (!s_inited) {
        if (err != NULL) {
            *err = "wifi not started";
        }
        return false;
    }
    if (s_scan_running) {
        /* A scan whose result was never collected must not lock the button
         * for the rest of the boot; retire it once it is clearly stale. */
        const bool stale = (uint32_t)(now_ms() - s_scan_started_ms) > NI_SCAN_STALE_MS;
        if (!stale) {
            if (err != NULL) {
                *err = "scan already running";
            }
            return false;
        }
        esp_wifi_scan_stop();
        s_scan_running = false;
        s_scan_done = false;
        scan_release_station();
    }
    /* The scan blocks the radio for its duration, so it is capped to the 2.4 GHz
     * band this chip can join and to a short dwell time; the picker does not
     * need a thorough survey. */
    /* C++ (before C++20) has no designated initialisers: zero-init, then
     * assign. s_scan_time.active stays {0,0} unless set below. */
    wifi_scan_config_t cfg = {};
    cfg.ssid = NULL;
    cfg.bssid = NULL;
    cfg.channel = 0;
    cfg.show_hidden = false;
    cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    cfg.scan_time.active.min = 60;
    cfg.scan_time.active.max = 150;
    s_scan_done = false;
    s_scan_started_ms = now_ms();
    /* Mark running before starting so on_wifi_event() (STA_START fires
     * synchronously from esp_wifi_start inside scan_prepare_station) does not
     * kick off a real connection to the placeholder SSID. */
    s_scan_running = true;
    esp_err_t rc = scan_prepare_station();
    if (rc == ESP_OK) {
        rc = esp_wifi_scan_start(&cfg, false);
    }
    if (rc != ESP_OK) {
        /* Name the driver error: "ESP_FAIL" alone sent us looking at the
         * route table when the radio was the problem. */
        ESP_LOGW(TAG, "scan start failed: %s (%d)", esp_err_to_name(rc), (int)rc);
        if (err != NULL) {
            *err = esp_err_to_name(rc);
        }
        s_scan_running = false;
        scan_release_station();
        return false;
    }
    return true;
}

bool ni_wifi_scan_collect(wifi_ap_record_t *out, uint16_t *count, uint32_t timeout_ms)
{
    if (out == NULL || count == NULL) {
        return false;
    }
    const uint32_t deadline = now_ms() + timeout_ms;
    while (!s_scan_done) {
        if (now_ms() > deadline) {
            /* Abandon the scan so the next click starts clean. */
            esp_wifi_scan_stop();
            s_scan_running = false;
            scan_release_station();
            *count = 0;
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
    uint16_t found = *count;
    const esp_err_t rc = esp_wifi_scan_get_ap_records(&found, out);
    s_scan_running = false;
    s_scan_done = false;
    /* The bootstrap station only existed for this scan; drop it before the
     * results are handed back so the radio is back in AP-only shape whether
     * or not the driver accepted every record. */
    scan_release_station();
    if (rc != ESP_OK) {
        if (found > 0) {
            /* Some records were still retrievable: report them rather than
             * throwing away a usable list on a partial-driver error. */
            ESP_LOGW(TAG, "scan records: %s (%d), keeping %u",
                     esp_err_to_name(rc), (int)rc, (unsigned)found);
        } else {
            *count = 0;
            return false;
        }
    }
    *count = found;
    /* Strongest first: the picker shows the most likely network on top. */
    for (uint16_t i = 0; i < found; i++) {
        for (uint16_t j = i + 1; j < found; j++) {
            if (out[j].rssi > out[i].rssi) {
                const wifi_ap_record_t tmp = out[i];
                out[i] = out[j];
                out[j] = tmp;
            }
        }
    }
    return true;
}

void ni_wifi_scan_done_from_event(void)
{
    if (s_scan_running) {
        s_scan_done = true;
    }
}
