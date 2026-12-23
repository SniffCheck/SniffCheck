#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t tds3_ui_init(void);

void tds3_ui_set_status(const char *text);

void tds3_ui_request_gps_restart(void);
void tds3_ui_apply_brightness(void);

void tds3_ui_fab_show(bool visible);

void tds3_ui_open_rfenv(void);

void tds3_ui_open_settings(void);
void tds3_ui_open_theme(void);
void tds3_ui_open_quickedit(void);

void tds3_ui_fab_auto(bool visible);

void tds3_ui_quick_open(void);

bool tds3_scan_wanted(void);
void tds3_scan_set(bool on);

typedef enum {
    TDS3_GPS_ABSENT = 0,
    TDS3_GPS_SILENT,
    TDS3_GPS_SEARCHING,
    TDS3_GPS_FIX,
} tds3_gps_state_t;

typedef void (*tds3_ui_gps_restart_fn)(void);
void tds3_ui_set_gps_restart_cb(tds3_ui_gps_restart_fn fn);

typedef struct {

    bool     link_up;
    uint8_t  node_addr;
    uint32_t bus_hz;
    uint32_t last_pull_b;
    uint32_t last_pull_ms;
    uint32_t kbps;
    uint32_t pulls;
    uint32_t link_drops;

    uint8_t  node_id[3];
    uint32_t node_seq;
    uint32_t node_uptime_s;
    uint16_t node_wifi;
    uint16_t node_ble;
    uint32_t node_heap_kb;
    uint32_t node_psram_kb;

    uint32_t head_internal_kb;
    uint32_t head_psram_kb;
    uint32_t head_uptime_s;

    uint32_t batt_mv;
    bool     batt_readable;
} tds3_health_t;

void tds3_ui_set_health(const tds3_health_t *h);

const tds3_health_t *tds3_ui_health(void);

typedef struct {
    tds3_gps_state_t state;
    uint8_t  quality, sats, valid;
    uint16_t hdop_e2;
    int32_t  alt_cm, lat_e7, lon_e7;
    uint32_t age_ms;
    bool     seen;
} tds3_gps_snap_t;

void tds3_ui_gps_snapshot(tds3_gps_snap_t *out);

void tds3_ui_set_gps(tds3_gps_state_t state, uint8_t sats, uint16_t hdop_e2,
                     int32_t lat_e7, int32_t lon_e7);

void tds3_ui_set_gps_detail(uint8_t quality, uint8_t sats, uint16_t hdop_e2,
                            int32_t alt_cm, uint32_t age_ms, uint8_t valid);

#if TDS3_NAV_SELFTEST
void tds3_ui_navtest(void);
#endif
