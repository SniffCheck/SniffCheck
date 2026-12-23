#include "sv_motion.h"

#include <math.h>
#include <string.h>

#include "esp_log.h"

static const char *TAG = "sv_motion";

#define STILL_MAX     50
#define WALK_MIN      70
#define FOOT_MAX     450
#define DRIVE_MIN    450

#define FLOOR_M            15
#define FLOOR_PER_HDOP_M   10
#define HDOP_MAX_E2       500

#define TO_WALK        3
#define TO_DRIVE       2
#define WALK_TO_STILL 12
#define DRIVE_TO_STILL 24
#define DRIVE_TO_WALK 24
#define LOST_S       120

#define MIN_SATS       4

#define SOG_WALK_MIN   45
#define SOG_DRIVE_MIN 250

#define DRIFT_RING     60
#define DRIFT_MIN_PTS  10

#define START_WIN_S   60
#define START_MIN_M   36

#define RING (START_WIN_S + SV_MOT_EVAL_S + 4)

typedef struct {
    int32_t  lat, lon;
    uint32_t t;
    uint16_t hdop_e2;
    uint16_t sog;
} pt_t;

static struct {
    int32_t  lat, lon;
    uint32_t t;
} s_drift[DRIFT_RING];
static int s_drift_head, s_drift_n;

static pt_t     s_ring[RING];
static int      s_head, s_n;
static uint32_t s_last_eval, s_last_good;

static sv_motion_t s_state = SV_MOTION_UNKNOWN;
static uint32_t s_since;
static uint16_t s_speed_dms;
static uint32_t s_trip_m, s_trip_start;
static pt_t     s_step_from;
static bool     s_step_have;

typedef enum { C_STILL, C_WALK, C_FOOT, C_DRIVE } cls_t;
static cls_t s_run_cls;
static int   s_run;
static uint32_t s_run_t0;
static uint32_t s_onset;

const char *sv_motion_name(sv_motion_t m)
{
    switch (m) {
    case SV_MOTION_STILL:   return "still";
    case SV_MOTION_WALKING: return "walking";
    case SV_MOTION_DRIVING: return "driving";
    default:                return "unknown";
    }
}

static float dist_m(const pt_t *a, const pt_t *b)
{
    const float k = 0.011131949f;
    const float lat = (float)(a->lat + b->lat) * 0.5e-7f * (float)M_PI / 180.0f;
    const float dy = (float)(b->lat - a->lat) * k;
    const float dx = (float)(b->lon - a->lon) * k * cosf(lat);
    return sqrtf(dx * dx + dy * dy);
}

static void enter(sv_motion_t st, uint32_t now, const pt_t *here, int cms, int dm)
{
    const bool trip = st == SV_MOTION_WALKING || st == SV_MOTION_DRIVING;
    ESP_LOGI(TAG, "%s -> %s (%d.%02d m/s, %d m in the window; trip %lu m / %lu s)",
             sv_motion_name(s_state), sv_motion_name(st), cms / 100, cms % 100, dm,
             (unsigned long)s_trip_m,
             (unsigned long)(s_trip_start ? now - s_trip_start : 0));
    s_state = st;
    s_since = now;

    s_onset = s_run_t0 && s_run_t0 <= now ? s_run_t0 : now;
    s_run = 0;

    s_trip_m = 0;
    s_trip_start = trip ? now : 0;
    s_step_from = *here;
    s_step_have = trip;
}

static void evaluate(uint32_t now)
{
    if (!s_n) {
        return;
    }
    const pt_t *cur = &s_ring[(s_head + RING - 1) % RING];

    const pt_t *old = NULL, *start = NULL;
    for (int i = 0; i < s_n; i++) {
        const pt_t *p = &s_ring[(s_head + RING - s_n + i) % RING];
        if (!start && cur->t - p->t <= START_WIN_S) {
            start = p;
        }
        if (cur->t - p->t <= SV_MOT_WIN_S) {
            old = p;
            break;
        }
    }
    if (!old || cur->t - old->t < SV_MOT_WIN_S / 2) {
        return;
    }
    const uint32_t dt = cur->t - old->t;
    const float d = dist_m(old, cur);
    const uint16_t hd = old->hdop_e2 > cur->hdop_e2 ? old->hdop_e2 : cur->hdop_e2;
    float floor_m = (float)FLOOR_PER_HDOP_M * (float)hd / 100.0f;
    if (floor_m < FLOOR_M) {
        floor_m = FLOOR_M;
    }
    int cms = (int)(d * 100.0f / (float)dt);

    cls_t c;
    if (d < floor_m || cms < STILL_MAX) {
        c = C_STILL;
        cms = d < floor_m ? 0 : cms;
    } else if (cms < WALK_MIN) {
        cms = 0;
        c = C_STILL;
    } else if (cms <= 250) {
        c = C_WALK;
    } else if (cms < DRIVE_MIN) {
        c = C_FOOT;
    } else {
        c = C_DRIVE;
    }

    if (c != C_STILL) {
        uint32_t sum = 0;
        int ns = 0, np = 0;
        for (int i = 0; i < s_n; i++) {
            const pt_t *p = &s_ring[(s_head + RING - s_n + i) % RING];
            if (p->t < old->t) {
                continue;
            }
            np++;
            if (p->sog != UINT16_MAX) {
                sum += p->sog;
                ns++;
            }
        }
        if (ns && ns * 2 >= np) {
            const uint32_t sog = sum / (uint32_t)ns;
            if (sog < SOG_WALK_MIN) {
                ESP_LOGD(TAG, "veto: %d m in %lu s but Doppler %lu cm/s - wander",
                         (int)d, (unsigned long)dt, (unsigned long)sog);
                c = C_STILL;
                cms = 0;
            } else if (c == C_DRIVE && sog < SOG_DRIVE_MIN) {
                c = C_FOOT;
            }
        }
    }
    s_speed_dms = (uint16_t)(cms / 10);

    if (c == s_run_cls) {
        s_run++;
    } else {
        s_run_cls = c;
        s_run = 1;

        s_run_t0 = c == C_STILL ? old->t : old->t + (cur->t - old->t) / 2;
    }

    if (s_step_have && c != C_STILL) {
        const float step = dist_m(&s_step_from, cur);
        if (step >= floor_m) {
            s_trip_m += (uint32_t)step;
            s_step_from = *cur;
        }
    }

    const bool foot = c == C_WALK || c == C_FOOT;

    bool progress = false;
    if (foot && start && cur->t - start->t >= START_WIN_S - SV_MOT_EVAL_S) {
        const float d2 = dist_m(start, cur);
        progress = d2 >= 2.0f * floor_m && d2 >= START_MIN_M;
    }
    sv_motion_t to = s_state;
    switch (s_state) {
    case SV_MOTION_UNKNOWN:
        to = c == C_DRIVE ? SV_MOTION_DRIVING
           : foot && progress ? SV_MOTION_WALKING : SV_MOTION_STILL;
        break;
    case SV_MOTION_STILL:
        if (c == C_DRIVE && s_run >= TO_DRIVE) {
            to = SV_MOTION_DRIVING;
        } else if (foot && s_run >= TO_WALK && progress) {
            to = SV_MOTION_WALKING;
        }
        break;
    case SV_MOTION_WALKING:
        if (c == C_DRIVE && s_run >= TO_DRIVE) {
            to = SV_MOTION_DRIVING;
        } else if (c == C_STILL && s_run >= WALK_TO_STILL) {
            to = SV_MOTION_STILL;
        }
        break;
    case SV_MOTION_DRIVING:
        if (c == C_STILL && s_run >= DRIVE_TO_STILL) {
            to = SV_MOTION_STILL;
        } else if (c == C_WALK && s_run >= DRIVE_TO_WALK) {
            to = SV_MOTION_WALKING;
        }
        break;
    }
    if (to != s_state) {
        enter(to, now, cur, cms, (int)d);
    }
}

void sv_motion_fix(int32_t lat_e7, int32_t lon_e7, uint16_t hdop_e2, uint8_t sats,
                   uint16_t sog_cms, bool valid, uint32_t now_s)
{
    if (valid && (lat_e7 || lon_e7)) {
        s_drift[s_drift_head].lat = lat_e7;
        s_drift[s_drift_head].lon = lon_e7;
        s_drift[s_drift_head].t = now_s;
        s_drift_head = (s_drift_head + 1) % DRIFT_RING;
        if (s_drift_n < DRIFT_RING) {
            s_drift_n++;
        }
    }
    const bool usable = valid && (lat_e7 || lon_e7) && hdop_e2 &&
                        hdop_e2 <= HDOP_MAX_E2 && sats >= MIN_SATS;
    if (usable) {
        s_ring[s_head] = (pt_t){ lat_e7, lon_e7, now_s, hdop_e2, sog_cms };
        s_head = (s_head + 1) % RING;
        if (s_n < RING) {
            s_n++;
        }
        s_last_good = now_s;
    } else if (s_state != SV_MOTION_UNKNOWN && now_s - s_last_good > LOST_S) {

        ESP_LOGI(TAG, "%s -> unknown (no usable fix for %d s)",
                 sv_motion_name(s_state), LOST_S);
        s_state = SV_MOTION_UNKNOWN;
        s_since = now_s;
        s_onset = now_s;
        s_n = 0;
        s_run = 0;
        s_trip_m = 0;
        s_trip_start = 0;
        s_step_have = false;
        s_speed_dms = 0;
    }
    if (now_s - s_last_eval >= SV_MOT_EVAL_S) {
        s_last_eval = now_s;
        if (usable) {
            evaluate(now_s);
        }
    }
}

void sv_motion_get(sv_motion_info_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->state = s_state;
    out->speed_dms = s_speed_dms;
    out->since_s = s_since;
    out->onset_s = s_onset;
    out->trip_m = s_trip_m;
    out->trip_s = s_trip_start ? s_last_good - s_trip_start : 0;

    if (s_state == SV_MOTION_WALKING || s_state == SV_MOTION_DRIVING) {
        return;
    }
    const int newest = (s_drift_head + DRIFT_RING - 1) % DRIFT_RING;
    int64_t slat = 0, slon = 0;
    int n = 0;
    for (int i = 0; i < s_drift_n; i++) {
        const int j = (s_drift_head + DRIFT_RING - 1 - i) % DRIFT_RING;

        if (s_drift[newest].t - s_drift[j].t > DRIFT_RING ||
            (s_since && s_drift[j].t < s_since)) {
            break;
        }
        slat += s_drift[j].lat;
        slon += s_drift[j].lon;
        n++;
    }
    if (n < DRIFT_MIN_PTS) {
        return;
    }
    const pt_t c = { (int32_t)(slat / n), (int32_t)(slon / n), 0, 0, 0 };
    float ss = 0;
    for (int i = 0; i < n; i++) {
        const int j = (s_drift_head + DRIFT_RING - 1 - i) % DRIFT_RING;
        const pt_t p = { s_drift[j].lat, s_drift[j].lon, 0, 0, 0 };
        const float d = dist_m(&c, &p);
        ss += d * d;
    }
    const float rms = sqrtf(ss / (float)n);
    out->drift_m = rms > 9999.0f ? 9999 : (uint16_t)(rms + 0.5f);
    out->drift_ok = true;
}

sv_motion_t sv_motion_state(void)
{
    return s_state;
}
