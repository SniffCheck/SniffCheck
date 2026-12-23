#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "analyzer.h"
#include "ble_scanner.h"

#define SC_CMP_MAX      192
#define SC_CMP_LABEL    18

#define SC_CMP_WIFI     0
#define SC_CMP_BLE      1

typedef struct {
    uint32_t key;
    uint8_t  kind;
    uint8_t  mac[6];
    char     label[SC_CMP_LABEL];
    bool     in_a, in_b;
} sc_cmp_dev_t;

typedef struct {
    uint16_t both, only_a, only_b;
    uint16_t a_total, b_total;
    bool     a_capped, b_capped;
    bool     a_short, b_short;
} sc_cmp_stats_t;

void sc_compare_begin(void);
void sc_compare_add_side(bool is_b,
                         const ap_score_t *scores, uint16_t n_scores,
                         const ble_results_t *ble,
                         bool replay_wifi_full, bool replay_ble_full);
void sc_compare_finish(void);

void                sc_compare_stats(sc_cmp_stats_t *out);
uint16_t            sc_compare_count(void);
const sc_cmp_dev_t *sc_compare_at(uint16_t idx);

uint16_t            sc_compare_count_of(uint8_t which);
const sc_cmp_dev_t *sc_compare_nth_of(uint8_t which, uint16_t n);
