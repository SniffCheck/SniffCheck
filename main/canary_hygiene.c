#include "canary_hygiene.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include <string.h>

static const char *TAG = "canary_hyg";

static uint8_t s_factory_mac[6];
static uint8_t s_run_mac[6];
static bool    s_active;
static bool    s_have_factory;

static char s_prev_hostname[64];
static bool s_have_prev_hostname;

void canary_hygiene_make_mac(uint8_t out[6], uint32_t r0, uint32_t r1)
{
    out[0] = (uint8_t)(r0 >>  0);
    out[1] = (uint8_t)(r0 >>  8);
    out[2] = (uint8_t)(r0 >> 16);
    out[3] = (uint8_t)(r1 >>  0);
    out[4] = (uint8_t)(r1 >>  8);
    out[5] = (uint8_t)(r1 >> 16);

    out[0] &= (uint8_t)~0x01u;
    out[0] |= 0x02u;
}

static esp_netif_t *sta_netif(void)
{

    return esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
}

esp_err_t canary_hygiene_apply(void)
{
    if (s_active) return ESP_OK;

    if (!s_have_factory) {
        esp_err_t r = esp_wifi_get_mac(WIFI_IF_STA, s_factory_mac);
        if (r != ESP_OK) {
            ESP_LOGW(TAG, "could not read the station MAC: %s", esp_err_to_name(r));
            return r;
        }
        s_have_factory = true;
    }

    canary_hygiene_make_mac(s_run_mac, esp_random(), esp_random());

    esp_err_t stopped = esp_wifi_stop();
    if (stopped != ESP_OK)
        ESP_LOGW(TAG, "wifi stop: %s (continuing)", esp_err_to_name(stopped));

    esp_err_t r = esp_wifi_set_mac(WIFI_IF_STA, s_run_mac);
    if (r != ESP_OK) ESP_LOGW(TAG, "set MAC: %s", esp_err_to_name(r));

    esp_err_t started = esp_wifi_start();
    if (started != ESP_OK) {

        ESP_LOGE(TAG, "wifi start after MAC change: %s", esp_err_to_name(started));
        return started;
    }

    esp_netif_t *sta = sta_netif();
    if (sta) {
        if (!s_have_prev_hostname) {
            const char *cur = NULL;
            if (esp_netif_get_hostname(sta, &cur) == ESP_OK && cur)
                snprintf(s_prev_hostname, sizeof(s_prev_hostname), "%s", cur);
            s_have_prev_hostname = true;
        }
        esp_err_t h = esp_netif_set_hostname(sta, "");
        if (h != ESP_OK) ESP_LOGW(TAG, "clear hostname: %s", esp_err_to_name(h));
    } else {
        ESP_LOGW(TAG, "no station netif — hostname not cleared");
    }

    s_active = (r == ESP_OK);
    ESP_LOGI(TAG, "hygiene on: MAC %02X:%02X:%02X:%02X:%02X:%02X, no hostname",
             s_run_mac[0], s_run_mac[1], s_run_mac[2],
             s_run_mac[3], s_run_mac[4], s_run_mac[5]);
    ESP_LOGI(TAG, "still disclosed: %s", canary_hygiene_residual());
    return r;
}

void canary_hygiene_restore(void)
{
    if (!s_have_factory) { s_active = false; return; }

    esp_err_t stopped = esp_wifi_stop();
    if (stopped != ESP_OK)
        ESP_LOGW(TAG, "wifi stop on restore: %s (continuing)", esp_err_to_name(stopped));

    esp_err_t r = esp_wifi_set_mac(WIFI_IF_STA, s_factory_mac);
    if (r != ESP_OK) ESP_LOGW(TAG, "restore MAC: %s (continuing)", esp_err_to_name(r));

    esp_err_t started = esp_wifi_start();
    if (started != ESP_OK)
        ESP_LOGE(TAG, "wifi start on restore: %s", esp_err_to_name(started));

    esp_netif_t *sta = sta_netif();
    if (sta && s_have_prev_hostname)
        (void)esp_netif_set_hostname(sta, s_prev_hostname);

    memset(s_run_mac, 0, sizeof(s_run_mac));
    s_active = false;
    ESP_LOGI(TAG, "hygiene off: factory MAC restored");
}

bool           canary_hygiene_active(void) { return s_active; }
const uint8_t *canary_hygiene_mac(void)    { return s_run_mac; }

const char *canary_hygiene_residual(void)
{
    return "DHCP opt 55 asks for a fixed short list (lwip); the stack is "
           "still identifiable";
}
