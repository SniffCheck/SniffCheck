#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifndef SC_MOTION_MAX_UNITS
#define SC_MOTION_MAX_UNITS  96
#endif

#define SC_MOTION_MIN_UNITS  6

#define SC_MOTION_MAX_GAP_MS  (10u * 60u * 1000u)

#define SC_MOTION_STILL_PCT   70
#define SC_MOTION_WALK_PCT    30

#define SC_MOTION_SETTLE      2

typedef enum {
    SC_MOTION_UNKNOWN = 0,
    SC_MOTION_STATIONARY,
    SC_MOTION_WALKING,
    SC_MOTION_DRIVING,
} sc_motion_t;

void sc_motion_reset(void);

void sc_motion_scan(const uint64_t *units, uint16_t n, uint32_t now_ms);

sc_motion_t sc_motion_state(void);

sc_motion_t sc_motion_measured(void);

uint8_t sc_motion_retained_pct(void);
bool    sc_motion_have_measure(void);

bool sc_motion_is_moving(void);

bool sc_motion_is_settled(void);

void        sc_motion_set_manual(sc_motion_t m);
sc_motion_t sc_motion_manual(void);
bool        sc_motion_is_manual(void);

const char *sc_motion_label(sc_motion_t m);

const char *sc_motion_note(void);
