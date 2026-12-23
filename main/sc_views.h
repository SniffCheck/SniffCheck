#pragma once

#include "analyzer.h"
#include "ble_scanner.h"
#include <stdint.h>

typedef struct {
    const ap_score_t    *scores;
    uint16_t             score_count;
    const ble_results_t *ble;
} sc_view_data_t;

typedef struct {
    const char *title;

    uint8_t (*page_count)(const sc_view_data_t *d);

    void (*render)(const sc_view_data_t *d, uint8_t page);
} sc_view_t;

uint8_t          sc_view_count(void);
const sc_view_t *sc_view_get(uint8_t i);
