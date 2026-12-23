#include "tds3_eui.h"

#include <string.h>

#include "esp_log.h"

#include "eui_db.h"

static const char *TAG = "tds3_eui";

static bool s_ready;

void tds3_eui_init(void)
{
    const esp_err_t err = eui_db_init();
    s_ready = (err == ESP_OK);
    if (s_ready) {
        ESP_LOGI(TAG, "EUI database open");
    } else {

        ESP_LOGW(TAG, "no EUI database (%s) - vendors will be blank",
                 esp_err_to_name(err));
    }
}

bool tds3_eui_ready(void)
{
    return s_ready;
}

const char *tds3_eui_vendor(const uint8_t mac[6])
{
    if (!s_ready || !mac) {
        return NULL;
    }

    const char *v = eui_lookup_mac(mac, NULL, NULL, NULL);
    return (v && v[0]) ? v : NULL;
}

const char *tds3_eui_appearance(uint16_t appearance)
{
    if (!s_ready || !appearance) {
        return NULL;
    }
    const char *v = eui_lookup_appearance(appearance, NULL, NULL);
    return (v && v[0]) ? v : NULL;
}

const char *tds3_eui_company(uint16_t cid)
{
    if (!s_ready || !cid) {
        return NULL;
    }
    const char *v = eui_lookup_company(cid, NULL, NULL);
    return (v && v[0]) ? v : NULL;
}

static bool node_answered(const char *s)
{
    return s && s[0] && strcmp(s, "(unknown)") != 0;
}

void tds3_eui_fill(char *dst, size_t dst_sz, const char *from_node,
                   const uint8_t mac[6], uint16_t company_id)
{
    if (!dst || dst_sz == 0) {
        return;
    }
    dst[0] = '\0';

    const char *v = NULL;
    if (node_answered(from_node)) {
        v = from_node;
    } else {
        v = tds3_eui_vendor(mac);
        if (!v) {

            v = tds3_eui_company(company_id);
        }
    }
    if (!v) {
        return;
    }

    strncpy(dst, v, dst_sz - 1);
    dst[dst_sz - 1] = '\0';
}
