#pragma once

#include <stdbool.h>
#include <stdint.h>

#define SV_MOT_EVAL_S   5
#define SV_MOT_WIN_S   30

typedef enum {
    SV_MOTION_UNKNOWN = 0,
    SV_MOTION_STILL,
    SV_MOTION_WALKING,
    SV_MOTION_DRIVING,
} sv_motion_t;

void sv_motion_fix(int32_t lat_e7, int32_t lon_e7, uint16_t hdop_e2, uint8_t sats,
                   uint16_t sog_cms, bool valid, uint32_t now_s);

typedef struct {
    sv_motion_t state;
    uint16_t speed_dms;
    uint32_t since_s;

    uint32_t onset_s;

    uint32_t trip_m;
    uint32_t trip_s;

    uint16_t drift_m;
    bool     drift_ok;
} sv_motion_info_t;

void sv_motion_get(sv_motion_info_t *out);
sv_motion_t sv_motion_state(void);

const char *sv_motion_name(sv_motion_t m);
