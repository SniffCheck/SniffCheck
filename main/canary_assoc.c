#include "canary_assoc.h"
#include "esp_attr.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include <string.h>

static const char *TAG = "canary_as";

#define BIT_CONNECTED     BIT0
#define BIT_DISCONNECTED  BIT1
#define BIT_GOT_IP        BIT2

#define VERIFY_DWELL_MS   400u
#define JOIN_MS          12000u
#define DHCP_MS          12000u

static EventGroupHandle_t s_events;
static volatile bool      s_cancel;
static volatile uint8_t   s_disc_reason;
static bool               s_handlers_on;
static esp_event_handler_instance_t s_h_conn, s_h_disc, s_h_ip;

const char *canary_assoc_state_str(canary_assoc_state_t s)
{
    switch (s) {
    case CANARY_ASSOC_IDLE:      return "idle";
    case CANARY_ASSOC_VERIFYING: return "verifying";
    case CANARY_ASSOC_JOINING:   return "joining";
    case CANARY_ASSOC_DHCP:      return "dhcp";
    case CANARY_ASSOC_UP:        return "up";
    case CANARY_ASSOC_FAILED:    return "failed";
    default:                     return "?";
    }
}

void canary_assoc_cancel(void) { s_cancel = true; }

const char *canary_disc_reason_str(uint8_t reason)
{
    switch (reason) {
    case 2:
    case 15:
    case 202:
    case 204:
        return "The password was not accepted.";
    case 201:
        return "The access point was not there when we tried to join.";
    case 203:
        return "It answered, then would not let us associate.";
    case 205:
        return "The connection failed before it was established.";
    case 1:
        return "It refused without saying why.";
    case 5:
        return "It is full — too many devices are already on it.";
    default:
        return "The access point gave a reason this device does not "
               "have words for.";
    }
}

static volatile bool s_join_armed;

static void on_wifi(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base;
    if (id == WIFI_EVENT_STA_CONNECTED) {
        ESP_LOGI(TAG, "ev: STA_CONNECTED armed=%d", (int)s_join_armed);
        if (!s_join_armed) return;
        xEventGroupSetBits(s_events, BIT_CONNECTED);
    } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = (wifi_event_sta_disconnected_t *)data;
        ESP_LOGW(TAG, "ev: STA_DISCONNECTED armed=%d data=%p reason=%u "
                      "ssid_len=%u rssi=%d",
                 (int)s_join_armed, data,
                 d ? (unsigned)d->reason : 0u,
                 d ? (unsigned)d->ssid_len : 0u,
                 d ? (int)d->rssi : 0);
        if (!s_join_armed) return;
        s_disc_reason = d ? d->reason : 0;
        xEventGroupSetBits(s_events, BIT_DISCONNECTED);
    }
}

static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg; (void)base; (void)data;
    if (id == IP_EVENT_STA_GOT_IP) xEventGroupSetBits(s_events, BIT_GOT_IP);
}

static esp_err_t handlers_on(void)
{
    if (s_handlers_on) return ESP_OK;
    if (!s_events) s_events = xEventGroupCreate();
    if (!s_events) return ESP_ERR_NO_MEM;

    esp_err_t r;
    r = esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_STA_CONNECTED,
                                            on_wifi, NULL, &s_h_conn);
    if (r != ESP_OK) return r;
    r = esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED,
                                            on_wifi, NULL, &s_h_disc);
    if (r != ESP_OK) return r;
    r = esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                            on_ip, NULL, &s_h_ip);
    if (r != ESP_OK) return r;

    s_handlers_on = true;
    return ESP_OK;
}

static void handlers_off(void)
{
    if (!s_handlers_on) return;
    esp_event_handler_instance_unregister(WIFI_EVENT, WIFI_EVENT_STA_CONNECTED, s_h_conn);
    esp_event_handler_instance_unregister(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, s_h_disc);
    esp_event_handler_instance_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, s_h_ip);
    s_handlers_on = false;
}

static bool target_still_there(const canary_target_t *t, uint8_t *ch_out, int8_t *rssi_out)
{
    wifi_scan_config_t sc = {0};
    sc.bssid       = (uint8_t *)t->bssid;
    sc.channel     = t->channel;
    sc.show_hidden = true;
    sc.scan_type   = WIFI_SCAN_TYPE_PASSIVE;
    sc.scan_time.passive = VERIFY_DWELL_MS;

    esp_err_t r = esp_wifi_scan_start(&sc, true);
    if (r != ESP_OK) {
        ESP_LOGW(TAG, "verify scan: %s", esp_err_to_name(r));
        return false;
    }

    uint16_t n = 0;
    if (esp_wifi_scan_get_ap_num(&n) != ESP_OK || n == 0) {
        esp_wifi_clear_ap_list();
        return false;
    }

    static wifi_ap_record_t rec[4];
    uint16_t want = (n < 4) ? n : 4;
    bool found = false;
    if (esp_wifi_scan_get_ap_records(&want, rec) == ESP_OK) {
        for (uint16_t i = 0; i < want; i++) {
            if (memcmp(rec[i].bssid, t->bssid, 6) == 0) {
                if (ch_out)   *ch_out   = rec[i].primary;
                if (rssi_out) *rssi_out = rec[i].rssi;
                found = true;
                break;
            }
        }
    }
    esp_wifi_clear_ap_list();
    return found;
}

esp_err_t canary_assoc_run(const canary_target_t *t, const char *pass,
                           uint32_t timeout_ms, canary_assoc_result_t *out)
{
    if (!t || !out) return ESP_ERR_INVALID_ARG;

    memset(out, 0, sizeof(*out));
    s_cancel = false;
    s_disc_reason = 0;

    int64_t t0 = esp_timer_get_time();
    esp_err_t r = handlers_on();
    if (r != ESP_OK) { out->state = CANARY_ASSOC_FAILED; return r; }
    s_join_armed = false;
    xEventGroupClearBits(s_events, BIT_CONNECTED | BIT_DISCONNECTED | BIT_GOT_IP);

    out->state = CANARY_ASSOC_VERIFYING;
    uint8_t seen_ch = t->channel;
    int8_t  seen_rssi = 0;
    if (!target_still_there(t, &seen_ch, &seen_rssi)) {
        ESP_LOGW(TAG, "TARGET CHANGED — %02X:%02X:%02X:%02X:%02X:%02X is not on "
                 "channel %u any more; cancelled",
                 t->bssid[0], t->bssid[1], t->bssid[2],
                 t->bssid[3], t->bssid[4], t->bssid[5], (unsigned)t->channel);
        out->state = CANARY_ASSOC_FAILED;
        out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
        return ESP_ERR_NOT_FOUND;
    }
    out->verified = true;
    out->rssi = seen_rssi;
    ESP_LOGI(TAG, "target still on air: ch=%u rssi=%d", (unsigned)seen_ch, (int)seen_rssi);
    if (s_cancel) { out->state = CANARY_ASSOC_FAILED; return ESP_ERR_TIMEOUT; }

    out->state = CANARY_ASSOC_JOINING;

    wifi_config_t cfg = {0};

    size_t sl = strnlen(t->ssid, sizeof(cfg.sta.ssid));
    memcpy(cfg.sta.ssid, t->ssid, sl);
    if (pass && pass[0]) {
        size_t pl = strnlen(pass, sizeof(cfg.sta.password));
        memcpy(cfg.sta.password, pass, pl);
    }
    memcpy(cfg.sta.bssid, t->bssid, 6);
    cfg.sta.bssid_set = true;
    cfg.sta.channel   = seen_ch;
    cfg.sta.scan_method = WIFI_FAST_SCAN;

    cfg.sta.pmf_cfg.capable  = true;
    cfg.sta.pmf_cfg.required = false;
    cfg.sta.sae_pwe_h2e      = WPA3_SAE_PWE_BOTH;

    r = esp_wifi_set_config(WIFI_IF_STA, &cfg);

    memset(&cfg, 0, sizeof(cfg));
    if (r != ESP_OK) {
        ESP_LOGW(TAG, "set_config: %s", esp_err_to_name(r));
        out->state = CANARY_ASSOC_FAILED;
        return r;
    }

    xEventGroupClearBits(s_events, BIT_CONNECTED | BIT_DISCONNECTED | BIT_GOT_IP);
    s_disc_reason = 0;
    s_join_armed = true;

    r = esp_wifi_connect();
    if (r != ESP_OK) {
        s_join_armed = false;
        ESP_LOGW(TAG, "connect: %s", esp_err_to_name(r));
        out->state = CANARY_ASSOC_FAILED;
        return r;
    }

    uint32_t join_budget = (timeout_ms && timeout_ms < JOIN_MS) ? timeout_ms : JOIN_MS;
    EventBits_t bits = xEventGroupWaitBits(s_events, BIT_CONNECTED | BIT_DISCONNECTED,
                                           pdTRUE, pdFALSE, pdMS_TO_TICKS(join_budget));
    if (!(bits & BIT_CONNECTED)) {
        s_join_armed = false;
        out->join_timed_out = !(bits & BIT_DISCONNECTED);
        out->disconnect_reason = s_disc_reason;
        out->state = CANARY_ASSOC_FAILED;
        out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
        ESP_LOGW(TAG, "join failed: %s (reason %u)",
                 (bits & BIT_DISCONNECTED) ? "refused" : "timed out",
                 (unsigned)s_disc_reason);
        esp_wifi_disconnect();
        return (bits & BIT_DISCONNECTED) ? ESP_FAIL : ESP_ERR_TIMEOUT;
    }
    out->joined = true;

    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        memcpy(out->actual_bssid, ap.bssid, 6);
        out->actual_channel = ap.primary;
        out->rssi = ap.rssi;
        out->bssid_matched = (memcmp(ap.bssid, t->bssid, 6) == 0);
    }
    if (!out->bssid_matched) {

        ESP_LOGE(TAG, "JOINED THE WRONG AP — asked for "
                 "%02X:%02X:%02X:%02X:%02X:%02X, got %02X:%02X:%02X:%02X:%02X:%02X",
                 t->bssid[0], t->bssid[1], t->bssid[2],
                 t->bssid[3], t->bssid[4], t->bssid[5],
                 out->actual_bssid[0], out->actual_bssid[1], out->actual_bssid[2],
                 out->actual_bssid[3], out->actual_bssid[4], out->actual_bssid[5]);
        esp_wifi_disconnect();
        out->state = CANARY_ASSOC_FAILED;
        out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
        return ESP_ERR_INVALID_STATE;
    }
    ESP_LOGI(TAG, "joined %02X:%02X:%02X:%02X:%02X:%02X ch=%u rssi=%d",
             out->actual_bssid[0], out->actual_bssid[1], out->actual_bssid[2],
             out->actual_bssid[3], out->actual_bssid[4], out->actual_bssid[5],
             (unsigned)out->actual_channel, (int)out->rssi);

    if (s_cancel) { esp_wifi_disconnect(); out->state = CANARY_ASSOC_FAILED; return ESP_ERR_TIMEOUT; }

    out->state = CANARY_ASSOC_DHCP;
    bits = xEventGroupWaitBits(s_events, BIT_GOT_IP | BIT_DISCONNECTED,
                               pdTRUE, pdFALSE, pdMS_TO_TICKS(DHCP_MS));
    if (!(bits & BIT_GOT_IP)) {
        s_join_armed = false;

        ESP_LOGW(TAG, "no address: %s",
                 (bits & BIT_DISCONNECTED) ? "dropped during DHCP" : "DHCP timed out");
        esp_wifi_disconnect();
        out->state = CANARY_ASSOC_FAILED;
        out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
        return ESP_ERR_TIMEOUT;
    }
    out->got_ip = true;

    esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (sta) {
        esp_netif_ip_info_t ip;
        if (esp_netif_get_ip_info(sta, &ip) == ESP_OK) {
            out->ip      = ip.ip.addr;
            out->netmask = ip.netmask.addr;
            out->gateway = ip.gw.addr;
        }
        esp_netif_dns_info_t d;
        if (esp_netif_get_dns_info(sta, ESP_NETIF_DNS_MAIN, &d) == ESP_OK)
            out->dns1 = d.ip.u_addr.ip4.addr;
        if (esp_netif_get_dns_info(sta, ESP_NETIF_DNS_BACKUP, &d) == ESP_OK)
            out->dns2 = d.ip.u_addr.ip4.addr;
    }

    s_join_armed = false;

    out->state = CANARY_ASSOC_UP;
    out->elapsed_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000);
    ESP_LOGI(TAG, "up in %ums: ip=" IPSTR " gw=" IPSTR " dns=" IPSTR,
             (unsigned)out->elapsed_ms,
             IP2STR((esp_ip4_addr_t *)&out->ip),
             IP2STR((esp_ip4_addr_t *)&out->gateway),
             IP2STR((esp_ip4_addr_t *)&out->dns1));
    return ESP_OK;
}

void canary_assoc_verify_gone(canary_disconnect_proof_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->checked = true;
    out->at_ms = (uint32_t)(esp_timer_get_time() / 1000);

    wifi_ap_record_t ap;
    out->ap_info_gone = (esp_wifi_sta_get_ap_info(&ap) != ESP_OK);

    esp_netif_t *sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    esp_netif_ip_info_t ip;
    out->ip_released = true;
    if (sta && esp_netif_get_ip_info(sta, &ip) == ESP_OK && ip.ip.addr != 0)
        out->ip_released = false;

    ESP_LOGI(TAG, "disconnect proof: ap_gone=%d ip_released=%d",
             (int)out->ap_info_gone, (int)out->ip_released);
}

void canary_assoc_teardown(void)
{
    s_cancel = false;
    esp_err_t d = esp_wifi_disconnect();
    if (d != ESP_OK && d != ESP_ERR_WIFI_NOT_CONNECT && d != ESP_ERR_WIFI_NOT_STARTED)
        ESP_LOGW(TAG, "disconnect on teardown: %s (continuing)", esp_err_to_name(d));

    wifi_config_t blank = {0};
    (void)esp_wifi_set_config(WIFI_IF_STA, &blank);

    handlers_off();
}
