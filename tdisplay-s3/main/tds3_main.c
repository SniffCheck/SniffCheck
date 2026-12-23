
#include "tds3_boot.h"
#include "tds3_ota.h"
#include "tds3_scan.h"
#include "tds3_scantimer.h"
#include "tds3_sentinel.h"

#include "esp_lvgl_port.h"
#include "tds3_display.h"
#include "tds3_pins.h"
#include "tds3_touch.h"
#include "tds3_ui.h"
#include "sv_detect.h"
#include "sv_sess.h"
#include "sv_radio.h"
#include "sv_env.h"
#include "sv_clock.h"
#include "tds3_statusbar.h"
#include "sv_gps.h"
#include "sv_motion.h"
#include "sv_segrun.h"
#include "tds3_eui.h"
#include "tds3_model.h"
#include "tds3_settings.h"
#include "tds3_summary.h"
#include "tds3_theme.h"

#include "esp_chip_info.h"
#include "esp_err.h"
#include <stdio.h>
#include <inttypes.h>
#include <stdbool.h>
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_psram.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "tds3";

static adc_oneshot_unit_handle_t s_adc;
static adc_cali_handle_t s_cali;

static void battery_init(void)
{
    const adc_oneshot_unit_init_cfg_t unit = { .unit_id = ADC_UNIT_1 };
    if (adc_oneshot_new_unit(&unit, &s_adc) != ESP_OK) {
        ESP_LOGW(TAG, "battery ADC unavailable");
        return;
    }

    const adc_oneshot_chan_cfg_t ch = {
        .atten = ADC_ATTEN_DB_12,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    adc_oneshot_config_channel(s_adc, ADC_CHANNEL_3, &ch);

    const adc_cali_curve_fitting_config_t cal = {
        .unit_id = ADC_UNIT_1,
        .atten = ADC_ATTEN_DB_12,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    if (adc_cali_create_scheme_curve_fitting(&cal, &s_cali) != ESP_OK) {
        ESP_LOGW(TAG, "battery ADC uncalibrated - readings are approximate");
        s_cali = NULL;
    }
}

static bool battery_read_mv(uint32_t *out_mv)
{
    if (!s_adc) {
        return false;
    }

    int raw = 0;
    if (adc_oneshot_read(s_adc, ADC_CHANNEL_3, &raw) != ESP_OK) {
        return false;
    }

    int mv = 0;
    if (s_cali) {
        if (adc_cali_raw_to_voltage(s_cali, raw, &mv) != ESP_OK) {
            return false;
        }
    } else {
        mv = raw * 3100 / 4095;
    }

    const uint32_t cell_mv = (uint32_t)mv * 2;

    if (cell_mv < 2800 || cell_mv > 4400) {
        return false;
    }

    *out_mv = cell_mv;
    return true;
}

static void log_boot_banner(void)
{
    esp_chip_info_t chip;
    esp_chip_info(&chip);

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);

    ESP_LOGI(TAG, "SniffCheck Surveillance / T-Display-S3 Touch (standalone)");
    ESP_LOGI(TAG, "chip: esp32s3 rev %d.%d, %d core%s",
             chip.revision / 100, chip.revision % 100,
             chip.cores, chip.cores == 1 ? "" : "s");
    ESP_LOGI(TAG, "mac:  %02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    if (esp_psram_is_initialized()) {
        ESP_LOGI(TAG, "psram: %u KB", (unsigned)(esp_psram_get_size() / 1024));
    } else {
        ESP_LOGW(TAG, "psram: NOT initialised - check SPIRAM_MODE_OCT for the R8 module");
    }
    ESP_LOGI(TAG, "heap:  %u KB internal free",
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
}

void app_main(void)
{
    log_boot_banner();

    esp_err_t nerr = nvs_flash_init();
    if (nerr == ESP_ERR_NVS_NO_FREE_PAGES || nerr == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "nvs unusable (%s) - erasing and recreating",
                 esp_err_to_name(nerr));
        ESP_ERROR_CHECK(nvs_flash_erase());
        nerr = nvs_flash_init();
    }
    if (nerr != ESP_OK) {
        ESP_LOGE(TAG, "nvs_flash_init: %s - settings will not persist",
                 esp_err_to_name(nerr));
    }

    if (tds3_settings_load() != ESP_OK) {
        ESP_LOGW(TAG, "settings unavailable - using defaults");
    }
    ESP_LOGI(TAG, "theme: %s", tds3_theme_name(tds3_theme_id()));
    sv_clock_apply(tds3_settings()->tz);
    ESP_LOGI(TAG, "time zone: %s", sv_clock_zone_name(sv_clock_zone()));

    tds3_summary_load();

    tds3_eui_init();

    if (tds3_model_init() != ESP_OK) {
        ESP_LOGE(TAG, "session model unavailable - Summary blocks will be empty");
    }
    if (sv_detect_init() != ESP_OK) {
        ESP_LOGE(TAG, "detection table unavailable - nothing will be listed");
    }

    ESP_ERROR_CHECK(tds3_display_init());

    ESP_ERROR_CHECK(tds3_display_test_pattern());

    tds3_boot_logo(tds3_settings()->brightness);

    esp_err_t terr = tds3_touch_init();
    if (terr != ESP_OK) {
        ESP_LOGE(TAG, "touch init failed: %s", esp_err_to_name(terr));
    }

    ESP_ERROR_CHECK(tds3_ui_init());

    ESP_ERROR_CHECK_WITHOUT_ABORT(tds3_sentinel_init());

    tds3_ota_confirm();

#if TDS3_NAV_SELFTEST
    tds3_ui_navtest();
#endif
    battery_init();

    tds3_health_t health = {0};

    const esp_err_t rerr = sv_radio_init();
    if (rerr != ESP_OK) {
        ESP_LOGE(TAG, "radio init failed: %s", esp_err_to_name(rerr));
        tds3_statusbar_set_radio_failed(true);
        tds3_ui_set_status("Radio failed - see Device health");
    }

    const esp_err_t gerr = sv_gps_init();
    if (gerr != ESP_OK) {
        ESP_LOGE(TAG, "gps init failed: %s", esp_err_to_name(gerr));
    }
    tds3_ui_set_gps_restart_cb(sv_gps_cold_restart);

    const esp_err_t serr = sv_segrun_start();
    if (serr != ESP_OK) {
        ESP_LOGE(TAG, "timeline unavailable: %s", esp_err_to_name(serr));
    }

    const esp_err_t sserr = sv_sess_init();
    if (sserr != ESP_OK) {
        ESP_LOGE(TAG, "session store unavailable: %s", esp_err_to_name(sserr));
    }

    tds3_scan_push_plan();
    sv_radio_set_scanning(true);

    char line[64];
    uint32_t tick = 0;
    while (1) {
        health.head_internal_kb =
            (uint32_t)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024);
        health.head_psram_kb =
            (uint32_t)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024);
        health.head_uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
        health.batt_readable = battery_read_mv(&health.batt_mv);
        tds3_ui_set_health(&health);

        {
            sv_gps_fix_t g;
            sv_gps_get(&g);
            tds3_gps_state_t gs;
            if (g.age_ms == UINT32_MAX) {
                gs = TDS3_GPS_ABSENT;
            } else if (g.age_ms > 10000) {
                gs = TDS3_GPS_SILENT;
            } else if (g.quality > 0) {
                gs = TDS3_GPS_FIX;
            } else {
                gs = TDS3_GPS_SEARCHING;
            }
            const bool fix = gs == TDS3_GPS_FIX && g.valid;
            tds3_ui_set_gps(gs, g.sats, g.hdop_e2, g.lat_e7, g.lon_e7);
            tds3_ui_set_gps_detail(g.quality, g.sats, g.hdop_e2, g.alt_cm,
                                   g.age_ms, g.valid);

            sv_motion_fix(g.lat_e7, g.lon_e7, g.hdop_e2, g.sats, g.sog_cms, fix,
                          health.head_uptime_s);
            const sv_motion_t mo = sv_motion_state();
            const bool moving = mo == SV_MOTION_WALKING || mo == SV_MOTION_DRIVING;
            sv_radio_env_lock();
            sv_env_set_gps(g.lat_e7, g.lon_e7, fix);
            sv_env_set_moving(moving);
            sv_radio_env_unlock();
            sv_detect_set_position(g.lat_e7, g.lon_e7, fix);
            sv_detect_set_motion((uint8_t)mo);
        }

        tds3_scantimer_node_idle(!sv_radio_scanning());

        sv_counts_t c;
        sv_detect_counts(&c, 0);
        sv_radio_stats_t rs;
        sv_radio_stats(&rs);
        snprintf(line, sizeof(line), "%s | %u here %u seen",
                 sv_radio_scanning() ? "scanning" : "paused",
                 (unsigned)c.active, (unsigned)c.total);
        tds3_ui_set_status(line);

        if ((tick++ % 30) == 0) {
            ESP_LOGI(TAG, "cycles %lu aps %lu frames %lu probes %lu ble %lu/%lu "
                          "drops %lu | %u here %u seen, at least %u (%u settling, %lu rotations, "
                          "%lu on clock, %lu rejoins, %u locked, %lu returns, %lu undone, still %lus) | int %lukB",
                     (unsigned long)rs.cycles, (unsigned long)rs.aps_seen,
                     (unsigned long)rs.frames, (unsigned long)rs.probes,
                     (unsigned long)rs.ble_adv, (unsigned long)rs.ble_devices,
                     (unsigned long)rs.dropped, (unsigned)c.active,
                     (unsigned)c.total, (unsigned)c.at_least, (unsigned)c.settling,
                     (unsigned long)c.rotations, (unsigned long)c.on_clock,
                     (unsigned long)c.rejoins, (unsigned)c.locked, (unsigned long)c.returns,
                     (unsigned long)c.unlinked, (unsigned long)c.still_s,
                     (unsigned long)health.head_internal_kb);
        }
        sv_sess_tick();
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
