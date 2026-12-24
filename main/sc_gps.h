#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct {
    int32_t  lat_e7;
    int32_t  lon_e7;
    int32_t  alt_cm;
    uint16_t hdop_e2;
    uint8_t  quality;
    uint8_t  sats;
    bool     valid;

    uint16_t sog_cms;
    uint32_t age_ms;
} sc_gps_fix_t;

esp_err_t sc_gps_init(void);

void sc_gps_get(sc_gps_fix_t *out);

void sc_gps_cold_restart(void);

typedef enum {
    SC_GPS_WIRE_UNTESTED = 0,
    SC_GPS_WIRE_OK,
    SC_GPS_WIRE_NO_REPLY,
} sc_gps_wire_t;
sc_gps_wire_t sc_gps_wire(uint32_t *baud);

int  sc_gps_rx_pin(void);
void sc_gps_pps(uint32_t *count, uint32_t *age_ms, sc_gps_wire_t *wire);
