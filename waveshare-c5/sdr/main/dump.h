#pragma once
#include <stdint.h>

#define DUMP_MAX_SAMPLES 16380u

typedef enum {
    DUMP_80MSPS = 0, DUMP_40MSPS, DUMP_20MSPS, DUMP_10MSPS, DUMP_8MSPS, DUMP_4MSPS,
} dump_rate_t;

typedef enum {
    DUMP_OK = 0,
    DUMP_TIMEOUT,
    DUMP_OVERRUN,
    DUMP_BAD_ARGS,
} dump_err_t;

uint32_t dump_rate_hz(dump_rate_t r);

dump_err_t dump_capture(unsigned n, dump_rate_t rate, const uint32_t **out, uint32_t *elapsed_us);

static inline int dump_i(uint32_t w) { return (int)((int32_t)(w << 22) >> 22); }

static inline int dump_q(uint32_t w) { return -(int)((int32_t)(w << 12) >> 22); }

const char *dump_err_str(dump_err_t e);

void dump_snapshot(void);
void dump_shutdown(void);
