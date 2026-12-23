#include "wifi_owner.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "wifi_owner";

static volatile wifi_owner_t s_owner = WIFI_OWNER_SCANNER;
static SemaphoreHandle_t     s_lock;
static SemaphoreHandle_t     s_free;
static uint32_t              s_denied;
static volatile bool         s_scan_active;

void wifi_owner_init(void)
{
    if (s_lock) return;
    s_lock = xSemaphoreCreateMutex();
    s_free = xSemaphoreCreateBinary();
    s_owner  = WIFI_OWNER_SCANNER;
    s_denied = 0;
    s_scan_active = false;
    ESP_LOGI(TAG, "arbiter ready, owner=%s", wifi_owner_name(s_owner));
}

const char *wifi_owner_name(wifi_owner_t who)
{
    switch (who) {
    case WIFI_OWNER_NONE:    return "none";
    case WIFI_OWNER_SCANNER: return "scanner";
    case WIFI_OWNER_WEBAP:   return "webap";
    case WIFI_OWNER_CANARY:  return "canary";
    default:                 return "?";
    }
}

wifi_owner_t wifi_owner_current(void) { return s_owner; }
bool wifi_owner_may(wifi_owner_t who) { return who != WIFI_OWNER_NONE && s_owner == who; }
uint32_t wifi_owner_denied_count(void) { return s_denied; }

esp_err_t wifi_owner_acquire(wifi_owner_t who, uint32_t timeout_ms)
{
    if (who == WIFI_OWNER_NONE) return ESP_ERR_INVALID_ARG;
    if (!s_lock) wifi_owner_init();

    if (s_owner == who) {

        ESP_LOGE(TAG, "%s already owns the radio — double acquire",
                 wifi_owner_name(who));
        return ESP_ERR_INVALID_STATE;
    }

    const TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(timeout_ms);
    for (;;) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        bool resting = (s_owner == WIFI_OWNER_SCANNER || s_owner == WIFI_OWNER_NONE);
        if (resting && !s_scan_active) {
            wifi_owner_t prev = s_owner;
            s_owner = who;
            xSemaphoreGive(s_lock);
            ESP_LOGI(TAG, "%s -> %s", wifi_owner_name(prev), wifi_owner_name(who));
            return ESP_OK;
        }
        wifi_owner_t held = s_owner;
        bool busy = s_scan_active;
        xSemaphoreGive(s_lock);

        TickType_t now = xTaskGetTickCount();
        if ((int32_t)(deadline - now) <= 0) {
            ESP_LOGW(TAG, "%s could not take the radio: %s holds it%s",
                     wifi_owner_name(who), wifi_owner_name(held),
                     busy ? " (scan in flight)" : "");
            return ESP_ERR_TIMEOUT;
        }

        TickType_t wait = deadline - now;
        if (wait > pdMS_TO_TICKS(100)) wait = pdMS_TO_TICKS(100);
        xSemaphoreTake(s_free, wait);
    }
}

void wifi_owner_release(wifi_owner_t who)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_owner != who) {
        ESP_LOGW(TAG, "%s released a radio owned by %s — ignored",
                 wifi_owner_name(who), wifi_owner_name(s_owner));
        xSemaphoreGive(s_lock);
        return;
    }

    s_owner = WIFI_OWNER_SCANNER;
    xSemaphoreGive(s_lock);
    xSemaphoreGive(s_free);
    ESP_LOGI(TAG, "%s -> scanner", wifi_owner_name(who));
}

static bool guard(wifi_owner_t who, const char *what)
{
    if (wifi_owner_may(who)) return true;
    s_denied++;
    ESP_LOGE(TAG, "DENIED %s(%s): %s owns the radio",
             what, wifi_owner_name(who), wifi_owner_name(s_owner));
    return false;
}

esp_err_t wifi_owner_set_mode(wifi_owner_t who, wifi_mode_t mode)
{
    if (!guard(who, "set_mode")) return ESP_ERR_INVALID_STATE;
    return esp_wifi_set_mode(mode);
}

esp_err_t wifi_owner_set_channel(wifi_owner_t who, uint8_t ch, wifi_second_chan_t sec)
{
    if (!guard(who, "set_channel")) return ESP_ERR_INVALID_STATE;
    return esp_wifi_set_channel(ch, sec);
}

esp_err_t wifi_owner_set_promiscuous(wifi_owner_t who, bool enable)
{
    if (!guard(who, "set_promiscuous")) return ESP_ERR_INVALID_STATE;
    return esp_wifi_set_promiscuous(enable);
}

bool wifi_owner_scanner_begin(void)
{
    if (!s_lock) wifi_owner_init();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_owner != WIFI_OWNER_SCANNER) {
        ESP_LOGW(TAG, "scan refused: %s holds the radio", wifi_owner_name(s_owner));
        xSemaphoreGive(s_lock);
        return false;
    }
    s_scan_active = true;
    xSemaphoreGive(s_lock);
    return true;
}

void wifi_owner_scanner_end(void)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_scan_active = false;
    xSemaphoreGive(s_lock);

    xSemaphoreGive(s_free);
}

bool wifi_owner_scanner_busy(void) { return s_scan_active; }
