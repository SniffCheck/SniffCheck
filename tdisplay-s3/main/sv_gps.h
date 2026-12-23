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
} sv_gps_fix_t;

esp_err_t sv_gps_init(void);

void sv_gps_get(sv_gps_fix_t *out);

void sv_gps_cold_restart(void);

typedef enum {
    SV_GPS_WIRE_UNTESTED = 0,
    SV_GPS_WIRE_OK,
    SV_GPS_WIRE_NO_REPLY,
} sv_gps_wire_t;
sv_gps_wire_t sv_gps_wire(uint32_t *baud);

void sv_gps_pps(uint32_t *count, uint32_t *age_ms, sv_gps_wire_t *wire);
