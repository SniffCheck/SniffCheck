#pragma once

#include "analyzer.h"
#include "ble_scanner.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t records;
    uint16_t wifi;
    uint16_t ble;
    uint16_t scans;
    bool     wifi_full;
    bool     ble_full;
} replay_stats_t;

esp_err_t session_replay_load(const char *id,
                              ap_score_t *scores, uint16_t max_scores,
                              uint16_t *n_scores,
                              ble_results_t *ble,
                              replay_stats_t *st);
