#pragma once
#include <stdint.h>

#define SPEC_NFFT 256u

typedef struct {
    int16_t  bin_cdb[SPEC_NFFT];
    int16_t  floor_cdb;
    int16_t  total_cdb;
    int16_t  dc_i, dc_q;
    uint16_t clipped;
    uint16_t blocks;
} spec_t;

void spec_init(void);

void spec_compute(const uint32_t *words, unsigned n, spec_t *out);

int32_t spec_bin_hz(unsigned bin, uint32_t fs_hz);

unsigned spec_peaks(const spec_t *s, unsigned k, int16_t min_cdb, uint16_t *bins);
