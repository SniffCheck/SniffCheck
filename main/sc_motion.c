#include "sc_motion.h"

#include <string.h>

static uint64_t    s_prev[SC_MOTION_MAX_UNITS];
static uint16_t    s_prev_n;
static uint32_t    s_prev_ms;
static bool        s_have_prev;

static uint8_t     s_retained;
static bool        s_have_measure;

static sc_motion_t s_state;
static sc_motion_t s_pending;
static uint8_t     s_pending_n;

static sc_motion_t s_manual;

void sc_motion_reset(void)
{
    memset(s_prev, 0, sizeof(s_prev));
    s_prev_n = 0;
    s_prev_ms = 0;
    s_have_prev = false;
    s_retained = 0;
    s_have_measure = false;
    s_state = SC_MOTION_UNKNOWN;
    s_pending = SC_MOTION_UNKNOWN;
    s_pending_n = 0;
    s_manual = SC_MOTION_UNKNOWN;
}

static void remember(const uint64_t *units, uint16_t n, uint32_t now_ms)
{
    uint16_t keep = n > SC_MOTION_MAX_UNITS ? SC_MOTION_MAX_UNITS : n;
    memcpy(s_prev, units, keep * sizeof(uint64_t));
    s_prev_n = keep;
    s_prev_ms = now_ms;
    s_have_prev = true;
}

static sc_motion_t classify(uint8_t retained_pct)
{
    if (retained_pct >= SC_MOTION_STILL_PCT) return SC_MOTION_STATIONARY;
    if (retained_pct >= SC_MOTION_WALK_PCT)  return SC_MOTION_WALKING;
    return SC_MOTION_DRIVING;
}

void sc_motion_scan(const uint64_t *units, uint16_t n, uint32_t now_ms)
{
    if (!units) return;

    bool usable = s_have_prev &&
                  n >= SC_MOTION_MIN_UNITS &&
                  s_prev_n >= SC_MOTION_MIN_UNITS &&
                  (now_ms - s_prev_ms) <= SC_MOTION_MAX_GAP_MS;

    if (!usable) {
        s_have_measure = false;
        remember(units, n, now_ms);
        return;
    }

    uint16_t survived = 0;
    for (uint16_t i = 0; i < s_prev_n; i++) {
        for (uint16_t k = 0; k < n; k++)
            if (units[k] == s_prev[i]) { survived++; break; }
    }

    s_retained = (uint8_t)((uint32_t)survived * 100u / s_prev_n);
    s_have_measure = true;

    sc_motion_t seen = classify(s_retained);
    if (seen == s_pending) {
        if (s_pending_n < 0xFF) s_pending_n++;
    } else {
        s_pending = seen;
        s_pending_n = 1;
    }
    if (s_pending_n >= SC_MOTION_SETTLE) s_state = s_pending;

    remember(units, n, now_ms);
}

sc_motion_t sc_motion_measured(void) { return s_state; }

sc_motion_t sc_motion_state(void)
{

    return s_manual != SC_MOTION_UNKNOWN ? s_manual : s_state;
}

uint8_t sc_motion_retained_pct(void) { return s_have_measure ? s_retained : 0; }
bool    sc_motion_have_measure(void) { return s_have_measure; }

bool sc_motion_is_moving(void)
{
    sc_motion_t m = sc_motion_state();
    return m == SC_MOTION_WALKING || m == SC_MOTION_DRIVING;
}

bool sc_motion_is_settled(void)
{

    return sc_motion_state() == SC_MOTION_STATIONARY;
}

void sc_motion_set_manual(sc_motion_t m) { s_manual = m; }
sc_motion_t sc_motion_manual(void)       { return s_manual; }
bool sc_motion_is_manual(void)           { return s_manual != SC_MOTION_UNKNOWN; }

const char *sc_motion_label(sc_motion_t m)
{
    switch (m) {
    case SC_MOTION_STATIONARY: return "staying put";
    case SC_MOTION_WALKING:    return "moving slowly";
    case SC_MOTION_DRIVING:    return "moving quickly";
    case SC_MOTION_UNKNOWN:
    default:                   return "not sure";
    }
}

const char *sc_motion_note(void)
{
    if (sc_motion_is_manual())
        return "You have set this yourself, so it is not being guessed at.";

    if (!s_have_measure)
        return "Not enough to compare yet. One scan cannot say whether "
               "anything is changing.";

    switch (s_state) {
    case SC_MOTION_STATIONARY:
        return "Nearly everything heard a moment ago is still here, so this "
               "device is somewhere rather than going somewhere.";
    case SC_MOTION_WALKING:
        return "Some of what was here has gone and some is new. The "
               "surroundings are changing, but slowly.";
    case SC_MOTION_DRIVING:
        return "Almost nothing heard a moment ago is still here. Places are "
               "not learned while this is true - a stretch of road is not a "
               "place to remember.";
    case SC_MOTION_UNKNOWN:
    default:
        return "Not enough access points around to tell whether anything is "
               "changing.";
    }
}
