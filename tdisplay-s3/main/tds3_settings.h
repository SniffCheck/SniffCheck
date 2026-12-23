#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#define TDS3_SETTINGS_VERSION 6

#define TDS3_QUICK_DEFAULT 0x006Fu

typedef struct __attribute__((packed)) {
    uint16_t version;
    uint8_t  theme;
    uint8_t  brightness;
    uint16_t quick_mask;
    uint8_t  tutorial_done;

    uint16_t best_snake;
    uint16_t best_runner;
    uint16_t best_lanes;
    uint16_t epup_bones;

    uint8_t  scan_on_boot;
    uint16_t best_shooter;
    uint32_t epup_xp;
    char     ap_pass[20];

    uint8_t  sleep_after_s10;
    uint16_t best_sol;

    uint32_t epup_games;
    char     epup_name[16];
    uint8_t  epup_breed;
    uint16_t scan_dwell_ms;
    uint8_t  scan_ble_every;
    uint16_t scan_secs;
    uint16_t scan_chan_mask;

    uint8_t  tz;

} tds3_settings_t;

#define TDS3_SCAN_CH_5G   (1u << 15)

#define TDS3_AP_PASS_MIN  8
#define TDS3_AP_PASS_MAX  ((int)sizeof(((tds3_settings_t *)0)->ap_pass) - 1)

esp_err_t tds3_settings_load(void);

tds3_settings_t *tds3_settings(void);

esp_err_t tds3_settings_save(void);

esp_err_t tds3_settings_factory_reset(void);
