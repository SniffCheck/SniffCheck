#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_wifi_types.h"
#include "cluster_proto.h"

esp_err_t sv_radio_init(void);

void sv_radio_set_scanning(bool on);
bool sv_radio_scanning(void);

bool sv_radio_paused_for_ap(void);

void sv_radio_set_plan(const node_plan_t *plan);
bool sv_radio_run_over(void);

void sv_radio_focus(const uint8_t mac[6], uint8_t src, uint8_t channel);
void sv_radio_unfocus(void);

esp_err_t sv_radio_ap_start(wifi_config_t *ap);
esp_err_t sv_radio_ap_stop(void);
bool      sv_radio_ap_up(void);

typedef struct {
    uint32_t cycles;
    uint32_t aps_seen;
    uint32_t frames;
    uint32_t probes;
    uint32_t clients;
    uint32_t ble_adv;
    uint32_t ble_devices;
    uint32_t dropped;
    uint8_t  channel;
    bool     ble_up;
    bool     wifi_up;
} sv_radio_stats_t;

void sv_radio_stats(sv_radio_stats_t *out);

void sv_radio_env_lock(void);
void sv_radio_env_unlock(void);
