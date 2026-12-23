#pragma once

#include <stdint.h>
#include "spec.h"

#define B24_F0     2400
#define B24_RES    1
#define B24_N      101
#define B5_F0      5150
#define B5_RES     4
#define B5_N       176
#define BAND_USE_MHZ 12
#define BAND_DB_MIN  (-100)

typedef struct {
    uint16_t f0, res, n;
    int8_t   live[B5_N];
    int8_t   peak[B5_N];
    uint16_t busy[B5_N];
    int8_t   floor_db;
    uint16_t passes;
} band_t;

#define BAND_BUSY_DB 10

void band_init(band_t *b, uint16_t f0, uint16_t res, uint16_t n);
void band_clear_peaks(band_t *b);

void band_fold(band_t *b, const spec_t *s, unsigned centre_mhz, uint32_t fs_hz);

void band_end_pass(band_t *b);

unsigned band_centres(const band_t *b, unsigned *out, unsigned max);
