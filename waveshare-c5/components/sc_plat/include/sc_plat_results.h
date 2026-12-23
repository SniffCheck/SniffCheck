#pragma once

#include <stdint.h>
#include "sc_plat.h"

enum { SCR_IEEE154 = 1, SCR_SDR = 2 };

#define SCR_154_NETS 24

typedef struct {
    uint16_t pan;
    uint8_t  channel;
    uint8_t  kind;
    uint8_t  devices;
    uint8_t  permit_join;
    int8_t   rssi_max;
    uint8_t  has_ext_pan;
    uint32_t frames;
    uint8_t  ext_pan[8];
    char     name[17];
    uint8_t  _pad[3];
} scr_154_net_t;

typedef struct {
    uint8_t  kind, ver;
    uint8_t  nnet, dwell_s;
    uint32_t frames;
    uint32_t tx_events;
    uint16_t ch_frames[16];
    int8_t   ch_rssi_max[16];
    scr_154_net_t net[SCR_154_NETS];
} scr_154_t;

_Static_assert(sizeof(scr_154_t) <= SC_SURVEY_RES_MAX, "802.15.4 result too big for a survey stage");

#define SCR_SDR24_F0  2400
#define SCR_SDR24_RES 1
#define SCR_SDR24_N   101
#define SCR_SDR5_F0   5150
#define SCR_SDR5_RES  4
#define SCR_SDR5_N    176

typedef struct {
    uint8_t  kind, ver;
    uint16_t passes;
    int8_t   floor24, floor5;
    uint8_t  gain;
    uint8_t  _pad;
    uint32_t clipped;
    int8_t   peak24[SCR_SDR24_N];
    uint8_t  busy24[SCR_SDR24_N];
    int8_t   peak5[SCR_SDR5_N];
    uint8_t  busy5[SCR_SDR5_N];
} scr_sdr_t;

_Static_assert(sizeof(scr_sdr_t) <= SC_SURVEY_RES_MAX, "SDR result too big for a survey stage");
