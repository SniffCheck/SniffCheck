#include "wifi_scanner.h"
#include "wifi_owner.h"
#include "esp_attr.h"
#include "esp_wifi.h"
#include "esp_check.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "sc_scan";

static void scan_done_evt(void *arg, esp_event_base_t base, int32_t id, void *data);
static esp_event_handler_instance_t s_scan_done_h;

#define WIFI_ADV_ACTIVE_DWELL_MS   180u
#define WIFI_ADV_PASSIVE_DWELL_MS  250u

#define WIFI_WARDRIVE_DWELL_MS     110u
#define WIFI_DEEP_2G_DWELL_MS      300u

esp_err_t wifi_scanner_init(void)
{
    wifi_owner_init();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&cfg), TAG, "wifi init");
    ESP_RETURN_ON_ERROR(wifi_owner_set_mode(WIFI_OWNER_SCANNER, WIFI_MODE_STA),
                        TAG, "wifi sta mode");
    ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "wifi start");

    ESP_RETURN_ON_ERROR(esp_event_handler_instance_register(
                            WIFI_EVENT, WIFI_EVENT_SCAN_DONE, scan_done_evt,
                            NULL, &s_scan_done_h),
                        TAG, "scan_done handler");

    wifi_country_t country = {
        .cc = "US", .schan = 1, .nchan = 11,
        .policy = WIFI_COUNTRY_POLICY_MANUAL,
    };
    esp_err_t cerr = esp_wifi_set_country(&country);
    if (cerr != ESP_OK) {
        ESP_LOGW(TAG, "set country (DFS) failed: %s", esp_err_to_name(cerr));
    }

#if CONFIG_SOC_WIFI_SUPPORT_5G

    wifi_band_mode_t band_mode = WIFI_BAND_MODE_2G_ONLY;
    ESP_RETURN_ON_ERROR(esp_wifi_get_band_mode(&band_mode), TAG, "get band mode");
    if (band_mode != WIFI_BAND_MODE_AUTO) {
        ESP_RETURN_ON_ERROR(esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO), TAG, "set band auto");
        ESP_RETURN_ON_ERROR(esp_wifi_get_band_mode(&band_mode), TAG, "verify band mode");
    }
    ESP_LOGI(TAG, "band mode: %u (1=2G,2=5G,3=auto)", (unsigned)band_mode);
#endif

    ESP_LOGI(TAG, "Wi-Fi scanner ready");
    return ESP_OK;
}

static esp_err_t prepare_scan(bool two_g_only)
{
    wifi_mode_t mode;
    ESP_RETURN_ON_ERROR(esp_wifi_get_mode(&mode), TAG, "get mode");
    if (mode != WIFI_MODE_STA) {
        ESP_RETURN_ON_ERROR(wifi_owner_set_mode(WIFI_OWNER_SCANNER, WIFI_MODE_STA),
                            TAG, "set sta mode");
    }
#if CONFIG_SOC_WIFI_SUPPORT_5G
    wifi_band_mode_t want = two_g_only ? WIFI_BAND_MODE_2G_ONLY : WIFI_BAND_MODE_AUTO;
    wifi_band_mode_t band_mode = WIFI_BAND_MODE_2G_ONLY;
    ESP_RETURN_ON_ERROR(esp_wifi_get_band_mode(&band_mode), TAG, "get band mode");
    if (band_mode != want) {
        ESP_RETURN_ON_ERROR(esp_wifi_set_band_mode(want), TAG, "set band mode");

        vTaskDelay(pdMS_TO_TICKS(100));
    }
#else
    (void)two_g_only;
#endif
    return ESP_OK;
}

static void merge_record(scan_results_t *out, const wifi_ap_record_t *r)
{
    for (uint16_t i = 0; i < out->count; i++) {
        if (memcmp(out->entries[i].bssid, r->bssid, 6) == 0) {
            if (r->rssi > out->entries[i].rssi) out->entries[i].rssi = r->rssi;
            if (!out->entries[i].ssid[0] && r->ssid[0])
                strlcpy(out->entries[i].ssid, (const char *)r->ssid,
                        sizeof(out->entries[i].ssid));
            return;
        }
    }
    if (out->count >= WIFI_SCAN_MAX_APS) return;
    ap_record_t *e = &out->entries[out->count++];
    strlcpy(e->ssid, (const char *)r->ssid, sizeof(e->ssid));
    memcpy(e->bssid, r->bssid, 6);
    e->rssi    = r->rssi;
    e->channel = r->primary;
    e->band_5g = (r->primary >= 36);
    e->auth    = r->authmode;
}

static volatile wifi_scan_async_state_t s_async_state = WIFI_SCAN_ASYNC_IDLE;
static bool s_async_2g_only;

#define WIFI_SCAN_POLL_MS  20u
#define WIFI_SWEEP_LIMIT_MS 30000u

static void scan_done_evt(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base; (void)data;
    if (id == WIFI_EVENT_SCAN_DONE && s_async_state == WIFI_SCAN_ASYNC_RUNNING) {
        s_async_state = WIFI_SCAN_ASYNC_DONE;
    }
}

static esp_err_t async_start_cfg(const wifi_scan_config_t *cfg, bool band_2g_only)
{
    if (s_async_state != WIFI_SCAN_ASYNC_IDLE) return ESP_ERR_INVALID_STATE;
    ESP_RETURN_ON_ERROR(prepare_scan(band_2g_only), TAG, "prepare");

    s_async_2g_only = band_2g_only;
    s_async_state   = WIFI_SCAN_ASYNC_RUNNING;
    esp_err_t err = esp_wifi_scan_start(cfg, false);
    if (err != ESP_OK) {
        s_async_state = WIFI_SCAN_ASYNC_IDLE;
        return err;
    }
    return ESP_OK;
}

static void cfg_from_opts(wifi_scan_config_t *cfg, const wifi_scan_opts_t *opts)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->show_hidden = opts->show_hidden;
    if (opts->passive) {
        cfg->scan_type = WIFI_SCAN_TYPE_PASSIVE;
        if (opts->dwell_ms) cfg->scan_time.passive = opts->dwell_ms;
    } else {
        cfg->scan_type = WIFI_SCAN_TYPE_ACTIVE;
        if (opts->dwell_ms) {
            cfg->scan_time.active.min = opts->dwell_ms;
            cfg->scan_time.active.max = opts->dwell_ms;
        }
    }
}

esp_err_t wifi_scan_async_start(const wifi_scan_opts_t *opts)
{
    if (!opts) return async_start_cfg(NULL, false);
    wifi_scan_config_t cfg;
    cfg_from_opts(&cfg, opts);
    return async_start_cfg(&cfg, opts->band_2g_only);
}

esp_err_t wifi_scan_async_start_wardrive(bool include_5g)
{
    const wifi_scan_opts_t opts = {
        .show_hidden  = true,
        .passive      = false,
        .dwell_ms     = WIFI_WARDRIVE_DWELL_MS,
        .band_2g_only = !include_5g,
    };
    return wifi_scan_async_start(&opts);
}

wifi_scan_async_state_t wifi_scan_async_state(void)
{
    return s_async_state;
}

esp_err_t wifi_scan_async_collect(scan_results_t *out)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    if (s_async_state != WIFI_SCAN_ASYNC_DONE) return ESP_ERR_INVALID_STATE;
    s_async_state = WIFI_SCAN_ASYNC_IDLE;

    uint16_t ap_num = 0;
    esp_err_t err = esp_wifi_scan_get_ap_num(&ap_num);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "get ap num: %s", esp_err_to_name(err));
        if (s_async_2g_only) (void)prepare_scan(false);
        return err;
    }
    uint16_t num = (ap_num < WIFI_SCAN_MAX_APS) ? ap_num : WIFI_SCAN_MAX_APS;

    static EXT_RAM_BSS_ATTR wifi_ap_record_t raw[WIFI_SCAN_MAX_APS];
    memset(raw, 0, sizeof(raw));
    err = esp_wifi_scan_get_ap_records(&num, raw);
    esp_wifi_clear_ap_list();
    if (s_async_2g_only) (void)prepare_scan(false);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "get records: %s", esp_err_to_name(err));
        return err;
    }

    for (uint16_t i = 0; i < num; i++) merge_record(out, &raw[i]);
    return ESP_OK;
}

void wifi_scan_async_cancel(void)
{
    if (s_async_state == WIFI_SCAN_ASYNC_IDLE) return;
    if (s_async_state == WIFI_SCAN_ASYNC_RUNNING) {
        esp_err_t err = esp_wifi_scan_stop();
        if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED) {
            ESP_LOGD(TAG, "scan stop: %s", esp_err_to_name(err));
        }

        for (int i = 0; i < 10 && s_async_state == WIFI_SCAN_ASYNC_RUNNING; i++) {
            vTaskDelay(pdMS_TO_TICKS(WIFI_SCAN_POLL_MS));
        }
    }
    s_async_state = WIFI_SCAN_ASYNC_IDLE;
    esp_wifi_clear_ap_list();
    if (s_async_2g_only) (void)prepare_scan(false);
}

static esp_err_t scan_sweep(scan_results_t *out, const wifi_scan_opts_t *opts)
{
    ESP_RETURN_ON_ERROR(wifi_scan_async_start(opts), TAG, "scan start");

    uint32_t waited = 0;
    while (wifi_scan_async_state() == WIFI_SCAN_ASYNC_RUNNING) {
        vTaskDelay(pdMS_TO_TICKS(WIFI_SCAN_POLL_MS));
        waited += WIFI_SCAN_POLL_MS;
        if (waited >= WIFI_SWEEP_LIMIT_MS) {
            ESP_LOGW(TAG, "sweep lost its SCAN_DONE after %lu ms: stopping it, keeping results",
                     (unsigned long)waited);
            (void)esp_wifi_scan_stop();
            for (int i = 0; i < 50 && s_async_state == WIFI_SCAN_ASYNC_RUNNING; i++)
                vTaskDelay(pdMS_TO_TICKS(WIFI_SCAN_POLL_MS));
            if (s_async_state == WIFI_SCAN_ASYNC_RUNNING) s_async_state = WIFI_SCAN_ASYNC_DONE;
            break;
        }
    }
    return wifi_scan_async_collect(out);
}

static void log_results(const scan_results_t *out)
{
    for (uint16_t i = 0; i < out->count; i++) {
        const ap_record_t *e = &out->entries[i];
        ESP_LOGI(TAG, "AP[%u] ssid=\"%s\" bssid=%02X:%02X:%02X:%02X:%02X:%02X rssi=%d ch=%u band=%s auth=%d",
                 (unsigned)i, e->ssid[0] ? e->ssid : "<hidden>",
                 e->bssid[0], e->bssid[1], e->bssid[2],
                 e->bssid[3], e->bssid[4], e->bssid[5],
                 (int)e->rssi, (unsigned)e->channel,
                 e->band_5g ? "5G" : "2G", (int)e->auth);
    }
}

#define WIFI_LITE_DWELL_MS  150u

esp_err_t wifi_scan_run(scan_results_t *out)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    const wifi_scan_opts_t lite_opts = {
        .show_hidden = true, .passive = false,
        .dwell_ms = WIFI_LITE_DWELL_MS, .band_2g_only = false,
    };
    ESP_RETURN_ON_ERROR(scan_sweep(out, &lite_opts), TAG, "sweep");
    log_results(out);
    ESP_LOGI(TAG, "scan done: %u APs (1 sweep)", (unsigned)out->count);
    return ESP_OK;
}

esp_err_t wifi_scan_run_broad(scan_results_t *out, uint8_t active_sweeps, uint32_t max_ms)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    if (active_sweeps == 0) active_sweeps = 1;
    memset(out, 0, sizeof(*out));

    TickType_t t0 = xTaskGetTickCount();

    const wifi_scan_opts_t wardrive_opts = {
        .show_hidden = true, .passive = false,
        .dwell_ms = WIFI_DEEP_2G_DWELL_MS, .band_2g_only = true,
    };
    esp_err_t derr = scan_sweep(out, &wardrive_opts);
    if (derr != ESP_OK) {
        ESP_LOGW(TAG, "2.4 GHz max-dwell pass failed (%s); continuing", esp_err_to_name(derr));
    }

    const wifi_scan_opts_t active_opts = {
        .show_hidden = true, .passive = false, .dwell_ms = WIFI_ADV_ACTIVE_DWELL_MS,
    };
    uint8_t s = 0;
    for (; s < active_sweeps; s++) {
        esp_err_t err = scan_sweep(out, &active_opts);
        if (err != ESP_OK) {
            if (s == 0) return err;
            ESP_LOGW(TAG, "active sweep %u failed (%s); using partial results",
                     (unsigned)s, esp_err_to_name(err));
            break;
        }
        if (out->count >= WIFI_SCAN_MAX_APS) { s++; break; }
        if (pdTICKS_TO_MS(xTaskGetTickCount() - t0) >= max_ms) { s++; break; }
    }

    bool did_passive = false;
    if (out->count < WIFI_SCAN_MAX_APS &&
        pdTICKS_TO_MS(xTaskGetTickCount() - t0) < max_ms) {
        const wifi_scan_opts_t passive_opts = {
            .show_hidden = true, .passive = true, .dwell_ms = WIFI_ADV_PASSIVE_DWELL_MS,
        };
        esp_err_t err = scan_sweep(out, &passive_opts);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "passive full-band sweep failed (%s); active results kept",
                     esp_err_to_name(err));
        } else {
            did_passive = true;
        }
    }

    log_results(out);
    ESP_LOGI(TAG, "broad scan done: %u APs (%u active sweeps + %s passive, %lu ms)",
             (unsigned)out->count, (unsigned)s, did_passive ? "1" : "0",
             (unsigned long)pdTICKS_TO_MS(xTaskGetTickCount() - t0));
    return ESP_OK;
}

esp_err_t wifi_scan_run_wardrive(scan_results_t *out, bool include_5g)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));

    const wifi_scan_opts_t opts = {
        .show_hidden  = true,
        .passive      = false,
        .dwell_ms     = WIFI_WARDRIVE_DWELL_MS,
        .band_2g_only = !include_5g,
    };
    esp_err_t err = scan_sweep(out, &opts);

    if (!include_5g) (void)prepare_scan(false);

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "wardrive sweep failed (%s)", esp_err_to_name(err));
        return err;
    }
    log_results(out);
    ESP_LOGI(TAG, "wardrive scan done: %u APs (%s)",
             (unsigned)out->count, include_5g ? "2.4+5 GHz" : "2.4 GHz only");
    return ESP_OK;
}

esp_err_t wifi_scan_channels_append(scan_results_t *out, const uint8_t *chans,
                                    uint8_t n, uint16_t dwell_ms)
{
    if (!out || !chans || n == 0) return ESP_ERR_INVALID_ARG;
    if (!dwell_ms) dwell_ms = 80;

    ESP_RETURN_ON_ERROR(prepare_scan(false), TAG, "prepare");

    TickType_t t0 = xTaskGetTickCount();
    uint8_t swept = 0;
    for (uint8_t i = 0; i < n; i++) {
        wifi_scan_config_t cfg = {0};
        cfg.channel               = chans[i];
        cfg.show_hidden           = true;
        cfg.scan_type             = WIFI_SCAN_TYPE_ACTIVE;
        cfg.scan_time.active.min  = dwell_ms;
        cfg.scan_time.active.max  = dwell_ms;

        esp_err_t err = async_start_cfg(&cfg, false);
        if (err != ESP_OK) {
            ESP_LOGD(TAG, "scan ch %u: %s", chans[i], esp_err_to_name(err));
            continue;
        }
        swept++;
        while (wifi_scan_async_state() == WIFI_SCAN_ASYNC_RUNNING) {
            vTaskDelay(pdMS_TO_TICKS(WIFI_SCAN_POLL_MS));
        }
        (void)wifi_scan_async_collect(out);
    }

    ESP_LOGD(TAG, "channel segment: %u APs total over %u/%u channels @ %u ms (%lu ms)",
             (unsigned)out->count, (unsigned)swept, (unsigned)n, (unsigned)dwell_ms,
             (unsigned long)pdTICKS_TO_MS(xTaskGetTickCount() - t0));
    return ESP_OK;
}

esp_err_t wifi_scan_run_opts(scan_results_t *out, const wifi_scan_opts_t *opts)
{
    if (!out || !opts) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    esp_err_t err = scan_sweep(out, opts);
    if (err == ESP_OK) {
        log_results(out);
        ESP_LOGI(TAG, "scan done: %u APs (dwell %u ms%s)",
                 (unsigned)out->count, (unsigned)opts->dwell_ms,
                 opts->band_2g_only ? ", 2.4 GHz only" : "");
    }
    return err;
}

esp_err_t wifi_scan_run_channels(scan_results_t *out, const uint8_t *chans,
                                 uint8_t n, uint16_t dwell_ms)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    esp_err_t err = wifi_scan_channels_append(out, chans, n, dwell_ms);
    if (err == ESP_OK) {
        log_results(out);
        ESP_LOGI(TAG, "channel scan done: %u APs over %u channels @ %u ms",
                 (unsigned)out->count, (unsigned)n, (unsigned)(dwell_ms ? dwell_ms : 80));
    }
    return err;
}

esp_err_t wifi_scanner_deinit(void)
{
    wifi_scan_async_cancel();
    if (s_scan_done_h) {
        esp_event_handler_instance_unregister(WIFI_EVENT, WIFI_EVENT_SCAN_DONE,
                                              s_scan_done_h);
        s_scan_done_h = NULL;
    }

    esp_err_t err = esp_wifi_stop();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_INIT) {
        ESP_LOGE(TAG, "wifi stop failed: %s", esp_err_to_name(err));
        return err;
    }

    err = esp_wifi_deinit();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_INIT) {
        ESP_LOGE(TAG, "wifi deinit failed: %s", esp_err_to_name(err));
        return err;
    }

    esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (sta) {
        esp_netif_destroy_default_wifi(sta);
    }

    ESP_LOGI(TAG, "Wi-Fi torn down");
    return ESP_OK;
}
