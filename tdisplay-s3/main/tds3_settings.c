#include "tds3_settings.h"
#include "tds3_theme.h"

#include <string.h>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "tds3_set";

#define NVS_NAMESPACE "sc_head"
#define NVS_KEY       "settings"

static const tds3_settings_t s_defaults = {
    .version = TDS3_SETTINGS_VERSION,
    .theme = TDS3_THEME_LIGHT,
    .brightness = 60,
    .quick_mask = TDS3_QUICK_DEFAULT,
    .tutorial_done = 0,
    .scan_on_boot = 0,
    .sleep_after_s10 = 12,
    .tz = 1,
};

static tds3_settings_t s_live;

tds3_settings_t *tds3_settings(void)
{
    return &s_live;
}

esp_err_t tds3_settings_load(void)
{
    s_live = s_defaults;

    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "nvs_open: %s - running on defaults", esp_err_to_name(err));
        return err;
    }

    size_t stored_len = 0;
    err = nvs_get_blob(h, NVS_KEY, NULL, &stored_len);

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "no stored settings - writing defaults");
        nvs_set_blob(h, NVS_KEY, &s_live, sizeof(s_live));
        nvs_commit(h);
        nvs_close(h);
        tds3_theme_set(s_live.theme);
        return ESP_OK;
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "nvs_get_blob size: %s", esp_err_to_name(err));
        nvs_close(h);
        return err;
    }

    uint8_t buf[sizeof(tds3_settings_t) * 2];
    size_t read_len = stored_len > sizeof(buf) ? sizeof(buf) : stored_len;
    err = nvs_get_blob(h, NVS_KEY, buf, &read_len);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "nvs_get_blob: %s", esp_err_to_name(err));
        nvs_close(h);
        return err;
    }

    const size_t take = read_len < sizeof(s_live) ? read_len : sizeof(s_live);
    memcpy(&s_live, buf, take);

    const uint16_t stored_ver = s_live.version;
    if (stored_ver != TDS3_SETTINGS_VERSION) {
        ESP_LOGI(TAG, "settings v%u -> v%u, migrating (%u of %u bytes carried)",
                 (unsigned)stored_ver, TDS3_SETTINGS_VERSION,
                 (unsigned)take, (unsigned)sizeof(s_live));
        s_live.version = TDS3_SETTINGS_VERSION;
        nvs_set_blob(h, NVS_KEY, &s_live, sizeof(s_live));
        nvs_commit(h);
    }

    nvs_close(h);

    if (!tds3_theme_set(s_live.theme)) {
        ESP_LOGW(TAG, "stored theme %u unknown - using default",
                 (unsigned)s_live.theme);
        s_live.theme = s_defaults.theme;
        tds3_theme_set(s_live.theme);
    }

    ESP_LOGI(TAG, "settings loaded: theme=%s brightness=%u",
             tds3_theme_name(s_live.theme), (unsigned)s_live.brightness);
    return ESP_OK;
}

esp_err_t tds3_settings_save(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }

    s_live.version = TDS3_SETTINGS_VERSION;
    err = nvs_set_blob(h, NVS_KEY, &s_live, sizeof(s_live));
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);

    if (err != ESP_OK) {
        ESP_LOGW(TAG, "save failed: %s", esp_err_to_name(err));
    }
    return err;
}

esp_err_t tds3_settings_factory_reset(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        nvs_erase_key(h, NVS_KEY);
        nvs_commit(h);
        nvs_close(h);
    }

    s_live = s_defaults;
    tds3_theme_set(s_live.theme);
    ESP_LOGW(TAG, "settings factory reset");
    return err;
}
