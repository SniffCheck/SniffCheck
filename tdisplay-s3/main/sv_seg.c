#include "sv_seg.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sv_motion.h"

#ifdef SV_SEG_HOST
#include <pthread.h>
static pthread_mutex_t s_mx = PTHREAD_MUTEX_INITIALIZER;
#define LOCK()        pthread_mutex_lock(&s_mx)
#define UNLOCK()      pthread_mutex_unlock(&s_mx)
#define ALLOC(n)      calloc(1, (n))
#define LOGI(...)     do { if (getenv("SEG_VERBOSE")) { printf("seg: " __VA_ARGS__); printf("\n"); } } while (0)
#define LOGW(...)     do { printf("seg WARN: " __VA_ARGS__); printf("\n"); } while (0)
uint32_t sv_seg_host_random(void);
#define RANDOM()      sv_seg_host_random()
#define EXT_RAM_BSS_ATTR
#else
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
static const char *TAG = "sv_seg";
static SemaphoreHandle_t s_mx;
#define LOCK()        xSemaphoreTake(s_mx, portMAX_DELAY)
#define UNLOCK()      xSemaphoreGive(s_mx)

#define ALLOC(n)      heap_caps_calloc(1, (n), MALLOC_CAP_SPIRAM)
#define LOGI(...)     ESP_LOGI(TAG, __VA_ARGS__)
#define LOGW(...)     ESP_LOGW(TAG, __VA_ARGS__)
#define RANDOM()      esp_random()
#endif

#define SL_CAP     1024
#define SL_LM        64
#define SL_POS        (SEG_SLICE_S / SEG_POS_EVERY_S)
#define SL_PLACES     2
#define AG_CAP     4096
#define SEG_LMT      96
#define SEG_OPEN      3
#define RING         (SEG_TAIL_SLICES + 1)
#define NAME_CAP   4096
#define CROWD_CAP  1024
#define EVQ           8
#define FINQ          6
#define LOST_S      120

enum { E_EMPTY = 0, E_LIVE, E_TOMB };

typedef struct {
    uint8_t mac[6];
    uint8_t src;
    uint8_t st;
    uint8_t flags, cat, conf;
    int8_t  rssi;
    uint8_t first_off, last_off;
} sl_ent_t;

typedef struct __attribute__((packed)) {
    uint64_t unit;
    int8_t   rssi;
} sl_lm_t;

typedef struct {
    int32_t  lat, lon;
    uint32_t t;
} pos_t;

typedef struct {
    uint32_t t0;
    uint32_t owner;
    uint16_t n, used;
    uint16_t crowd;
    uint8_t  full;
    uint8_t  lm_n, pos_n, n_places;
    uint32_t places[SL_PLACES];
    pos_t    pos[SL_POS];
    sl_lm_t  lm[SL_LM];
    sl_ent_t e[SL_CAP];
} slice_t;

typedef struct {
    uint8_t  mac[6];
    uint8_t  src, st;
    uint8_t  flags, cat, conf;
    int8_t   rssi;
    uint16_t slices;
    uint16_t _pad;
    uint32_t first_s, last_s;
} ag_ent_t;

typedef struct {
    uint64_t unit;
    uint16_t slices;
    int8_t   rssi;
} lmt_t;

typedef struct {
    uint32_t n;
    int64_t  sum_lat, sum_lon;
    int32_t  min_lat, max_lat, min_lon, max_lon;
    bool     have_first;
    int32_t  first_lat, first_lon;
    bool     have_last;
    int32_t  last_lat, last_lon;
    uint32_t path_m;
    bool     step_have;
    int32_t  step_lat, step_lon;
} geo_t;

typedef struct {
    bool     used, closed;
    uint32_t seq;
    uint8_t  kind;
    bool     area, area_told;
    uint32_t start_s, start_utc, end_s;
    uint8_t  ident;
    uint32_t env_id;
    bool     env_new;
    char     env_name[SEG_ENV_NAME];
    uint16_t env_visits;
    geo_t    geo;
    uint32_t places[SEG_PLACES_MAX];
    uint8_t  n_places;
    uint16_t crowd_peak;
    uint32_t crowd_sum;
    uint16_t crowd_n;
    ag_ent_t *ag;
    uint16_t ag_n, ag_used;
    bool     ag_full;
    lmt_t    lm[SEG_LMT];
    uint8_t  lm_n;

    bool     walk_armed;
    uint32_t walk_r0;
    uint32_t t_inside;

    uint32_t first_place;
    uint32_t pend_place, pend_since;

    uint16_t dev_est, flag_est;
} seg_t;

typedef struct {
    uint8_t mac[6];
    uint8_t src;
    uint8_t st;
    char    name[SEG_NAME_LEN + 1];
} name_ent_t;

static bool      s_ready;
static uint16_t  s_boot;
static uint32_t  s_next_seq;

EXT_RAM_BSS_ATTR static seg_t s_seg[SEG_OPEN];
static ag_ent_t *s_agpool[SEG_OPEN];
static int       s_cur = -1;
static int       s_prev = -1;
static slice_t  *s_ringbuf[RING];
static int       s_ring_head, s_ring_n;
static name_ent_t *s_names;
static uint16_t  s_names_used;
static uint32_t *s_crowd;
static uint16_t  s_crowd_n;
static seg_catalog_t *s_cat;
static bool      s_cat_dirty;
static seg_event_rec_t s_evq[EVQ];
static int       s_ev_head, s_ev_n;
static seg_closed_t *s_finq[FINQ];
static int       s_fin_head, s_fin_n;
static uint32_t  s_last_pos_s;
static uint8_t   s_last_motion = SV_MOTION_UNKNOWN;
static uint32_t  s_closed_count;
static seg_input_t s_in;

const char *sv_seg_kind_name(uint8_t k)
{
    switch (k) {
    case SEG_VISIT: return "visit";
    case SEG_WALK:  return "walk";
    case SEG_DRIVE: return "drive";
    default:        return "none";
    }
}

static uint32_t mix(const uint8_t *b, int n, uint32_t h)
{
    for (int i = 0; i < n; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t key_hash(const uint8_t mac[6], uint8_t src)
{
    return mix(&src, 1, mix(mac, 6, 2166136261u));
}

static uint32_t dist_m(int32_t alat, int32_t alon, int32_t blat, int32_t blon)
{
    const double k = 1e-7 * M_PI / 180.0;
    const double x = (double)(blon - alon) * k * cos((double)(alat + blat) * 0.5 * k);
    const double y = (double)(blat - alat) * k;
    return (uint32_t)(sqrt(x * x + y * y) * 6371000.0);
}

static void event(uint8_t ev, const seg_t *s)
{
    seg_event_rec_t *e;
    if (s_ev_n == EVQ) {
        s_ev_head = (s_ev_head + 1) % EVQ;
        s_ev_n--;
    }
    e = &s_evq[(s_ev_head + s_ev_n) % EVQ];
    s_ev_n++;
    memset(e, 0, sizeof(*e));
    e->ev = ev;
    e->seq = s->seq;
    e->env_id = s->env_id;
    memcpy(e->name, s->env_name, SEG_ENV_NAME);
    e->visits = s->env_visits;
}

#define PATH_STEP_M 15

static void geo_add(geo_t *g, int32_t lat, int32_t lon)
{
    if (!g->n) {
        g->min_lat = g->max_lat = lat;
        g->min_lon = g->max_lon = lon;
    } else {
        if (lat < g->min_lat) g->min_lat = lat;
        if (lat > g->max_lat) g->max_lat = lat;
        if (lon < g->min_lon) g->min_lon = lon;
        if (lon > g->max_lon) g->max_lon = lon;
    }
    g->n++;
    g->sum_lat += lat;
    g->sum_lon += lon;
    if (!g->have_first) {
        g->have_first = true;
        g->first_lat = lat;
        g->first_lon = lon;
    }
    g->have_last = true;
    g->last_lat = lat;
    g->last_lon = lon;

    if (!g->step_have) {
        g->step_have = true;
        g->step_lat = lat;
        g->step_lon = lon;
    } else {
        const uint32_t d = dist_m(g->step_lat, g->step_lon, lat, lon);
        if (d >= PATH_STEP_M) {
            g->path_m += d;
            g->step_lat = lat;
            g->step_lon = lon;
        }
    }
}

static void geo_merge(geo_t *a, const geo_t *b)
{
    if (!b->n) {
        return;
    }
    if (!a->n) {
        *a = *b;
        return;
    }
    if (b->min_lat < a->min_lat) a->min_lat = b->min_lat;
    if (b->max_lat > a->max_lat) a->max_lat = b->max_lat;
    if (b->min_lon < a->min_lon) a->min_lon = b->min_lon;
    if (b->max_lon > a->max_lon) a->max_lon = b->max_lon;
    a->n += b->n;
    a->sum_lat += b->sum_lat;
    a->sum_lon += b->sum_lon;
    a->path_m += b->path_m;
    if (b->have_last) {
        a->have_last = true;
        a->last_lat = b->last_lat;
        a->last_lon = b->last_lon;
        a->step_have = b->step_have;
        a->step_lat = b->step_lat;
        a->step_lon = b->step_lon;
    }
}

static void geo_centre(const geo_t *g, int32_t *lat, int32_t *lon)
{
    *lat = g->n ? (int32_t)(g->sum_lat / (int64_t)g->n) : 0;
    *lon = g->n ? (int32_t)(g->sum_lon / (int64_t)g->n) : 0;
}

static uint32_t geo_radius(const geo_t *g)
{
    if (g->n < 2) {
        return 0;
    }
    return dist_m(g->min_lat, g->min_lon, g->max_lat, g->max_lon) / 2;
}

static slice_t *ring_at(int i)
{
    return s_ringbuf[(s_ring_head + i) % RING];
}

static slice_t *open_slice(void)
{
    return s_ring_n ? ring_at(s_ring_n - 1) : NULL;
}

static int seg_by_seq(uint32_t seq)
{
    for (int i = 0; i < SEG_OPEN; i++) {
        if (s_seg[i].used && s_seg[i].seq == seq) {
            return i;
        }
    }
    return -1;
}

static void seg_geo(const seg_t *s, geo_t *out)
{
    *out = s->geo;
    for (int i = 0; i < s_ring_n; i++) {
        const slice_t *sl = ring_at(i);
        if (sl->owner != s->seq) {
            continue;
        }
        for (int p = 0; p < sl->pos_n; p++) {
            geo_add(out, sl->pos[p].lat, sl->pos[p].lon);
        }
    }
}

static ag_ent_t *ag_find(seg_t *s, const uint8_t mac[6], uint8_t src, bool add)
{
    uint32_t h = key_hash(mac, src) & (AG_CAP - 1);
    ag_ent_t *tomb = NULL;
    for (int probe = 0; probe < AG_CAP; probe++) {
        ag_ent_t *e = &s->ag[h];
        if (e->st == E_EMPTY) {
            if (!add) {
                return NULL;
            }
            if (s->ag_n >= SEG_DEV_MAX) {
                s->ag_full = true;
                return NULL;
            }
            if (!tomb) {
                if (s->ag_used >= AG_CAP - 1) {
                    s->ag_full = true;
                    return NULL;
                }
                s->ag_used++;
                tomb = e;
            }
            memset(tomb, 0, sizeof(*tomb));
            memcpy(tomb->mac, mac, 6);
            tomb->src = src;
            tomb->st = E_LIVE;
            s->ag_n++;
            return tomb;
        }
        if (e->st == E_TOMB) {
            if (!tomb) {
                tomb = e;
            }
        } else if (e->src == src && memcmp(e->mac, mac, 6) == 0) {
            return e;
        }
        h = (h + 1) & (AG_CAP - 1);
    }
    return NULL;
}

static void ag_fold(seg_t *s, const uint8_t mac[6], uint8_t src, uint8_t flags,
                    uint8_t cat, uint8_t conf, int8_t rssi, uint16_t slices,
                    uint32_t first_s, uint32_t last_s)
{
    ag_ent_t *e = ag_find(s, mac, src, true);
    if (!e) {
        return;
    }
    if (!e->slices) {
        e->first_s = first_s;
        e->last_s = last_s;
        e->rssi = rssi;
    } else {
        if (first_s < e->first_s) e->first_s = first_s;
        if (last_s > e->last_s) e->last_s = last_s;
        if (rssi > e->rssi) e->rssi = rssi;
    }
    e->flags |= flags;
    if (conf > e->conf || !e->cat) {
        e->cat = cat ? cat : e->cat;
        e->conf = conf > e->conf ? conf : e->conf;
    }
    e->slices = (uint16_t)(e->slices + slices);
}

static void lm_fold(seg_t *s, uint64_t unit, int8_t rssi, uint16_t slices)
{
    for (int k = 0; k < s->lm_n; k++) {
        if (s->lm[k].unit == unit) {
            s->lm[k].slices = (uint16_t)(s->lm[k].slices + slices);
            if (rssi > s->lm[k].rssi) {
                s->lm[k].rssi = rssi;
            }
            return;
        }
    }
    int slot = -1;
    if (s->lm_n < SEG_LMT) {
        slot = s->lm_n++;
    } else {

        for (int k = 0; k < s->lm_n; k++) {
            if (s->lm[k].slices <= 1 && (slot < 0 || s->lm[k].rssi < s->lm[slot].rssi)) {
                slot = k;
            }
        }
        if (slot < 0) {
            return;
        }
    }
    s->lm[slot] = (lmt_t){ unit, slices, rssi };
}

static void places_add(uint32_t *pl, uint8_t *n, int max, uint32_t id)
{
    if (!id) {
        return;
    }
    for (int i = 0; i < *n; i++) {
        if (pl[i] == id) {
            return;
        }
    }
    if (*n < max) {
        pl[(*n)++] = id;
    }
}

static void slice_fold(seg_t *s, slice_t *sl)
{
    for (int i = 0; i < SL_CAP; i++) {
        const sl_ent_t *e = &sl->e[i];
        if (e->st == E_LIVE) {
            ag_fold(s, e->mac, e->src, e->flags, e->cat, e->conf, e->rssi, 1,
                    sl->t0 + e->first_off, sl->t0 + e->last_off);
        }
    }
    for (int k = 0; k < sl->lm_n; k++) {
        lm_fold(s, sl->lm[k].unit, sl->lm[k].rssi, 1);
    }
    for (int p = 0; p < sl->pos_n; p++) {
        geo_add(&s->geo, sl->pos[p].lat, sl->pos[p].lon);
    }
    for (int p = 0; p < sl->n_places; p++) {
        places_add(s->places, &s->n_places, SEG_PLACES_MAX, sl->places[p]);
    }
    if (sl->crowd > s->crowd_peak) {
        s->crowd_peak = sl->crowd;
    }
    s->crowd_sum += sl->crowd;
    s->crowd_n++;
}

static void slice_clear(slice_t *sl, uint32_t t0, uint32_t owner)
{
    memset(sl, 0, sizeof(*sl));
    sl->t0 = t0;
    sl->owner = owner;
}

static sl_ent_t *sl_find(slice_t *sl, const uint8_t mac[6], uint8_t src, bool add)
{
    uint32_t h = key_hash(mac, src) & (SL_CAP - 1);
    sl_ent_t *tomb = NULL;
    for (int probe = 0; probe < SL_CAP; probe++) {
        sl_ent_t *e = &sl->e[h];
        if (e->st == E_EMPTY) {
            if (!add) {
                return NULL;
            }
            if (sl->n >= SEG_SLICE_DEV) {
                sl->full = 1;
                return NULL;
            }
            if (!tomb) {
                if (sl->used >= SL_CAP - 1) {
                    sl->full = 1;
                    return NULL;
                }
                sl->used++;
                tomb = e;
            }
            memset(tomb, 0, sizeof(*tomb));
            memcpy(tomb->mac, mac, 6);
            tomb->src = src;
            tomb->st = E_LIVE;
            tomb->rssi = -128;
            sl->n++;
            return tomb;
        }
        if (e->st == E_TOMB) {
            if (!tomb) {
                tomb = e;
            }
        } else if (e->src == src && memcmp(e->mac, mac, 6) == 0) {
            return e;
        }
        h = (h + 1) & (SL_CAP - 1);
    }
    return NULL;
}

static void name_put(const uint8_t mac[6], uint8_t src, const char *name)
{
    if (!name || !name[0]) {
        return;
    }
    if (s_names_used >= NAME_CAP * 3 / 4) {

        memset(s_names, 0, sizeof(name_ent_t) * NAME_CAP);
        s_names_used = 0;
    }
    uint32_t h = key_hash(mac, src) & (NAME_CAP - 1);
    for (int probe = 0; probe < NAME_CAP; probe++) {
        name_ent_t *e = &s_names[h];
        if (!e->st || (e->src == src && memcmp(e->mac, mac, 6) == 0)) {
            if (!e->st) {
                s_names_used++;
                e->st = 1;
                memcpy(e->mac, mac, 6);
                e->src = src;
            }

            size_t j = 0;
            for (size_t i = 0; name[i] && j < SEG_NAME_LEN; i++) {
                const unsigned char c = (unsigned char)name[i];
                e->name[j++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
            }
            e->name[j] = 0;
            return;
        }
        h = (h + 1) & (NAME_CAP - 1);
    }
}

static const char *name_get(const uint8_t mac[6], uint8_t src)
{
    uint32_t h = key_hash(mac, src) & (NAME_CAP - 1);
    for (int probe = 0; probe < NAME_CAP; probe++) {
        const name_ent_t *e = &s_names[h];
        if (!e->st) {
            return NULL;
        }
        if (e->src == src && memcmp(e->mac, mac, 6) == 0) {
            return e->name;
        }
        h = (h + 1) & (NAME_CAP - 1);
    }
    return NULL;
}

static seg_env_t *env_find(uint32_t id)
{
    for (int i = 0; i < s_cat->n; i++) {
        if (s_cat->env[i].id == id) {
            return &s_cat->env[i];
        }
    }
    return NULL;
}

static uint32_t env_match_locked(const uint64_t *units, int nu, bool has_pos, int32_t lat,
                                 int32_t lon, uint16_t radius, const uint32_t *places,
                                 int np, int *overlap_out)
{
    uint32_t best = 0;
    int best_sc = -1, best_ov = 0;
    for (int i = 0; i < s_cat->n; i++) {
        const seg_env_t *e = &s_cat->env[i];

        bool place_hit = false;
        for (int a = 0; a < np && !place_hit; a++) {
            place_hit = places[a] && places[a] == e->id;
            for (int b = 0; b < e->n_places && !place_hit; b++) {
                if (places[a] && places[a] == e->places[b]) {
                    place_hit = true;
                    break;
                }
            }
        }
        int shared = 0;
        for (int a = 0; a < nu; a++) {
            for (int b = 0; b < e->lm_n; b++) {
                if (units[a] == e->lm[b].unit) {
                    shared++;
                    break;
                }
            }
        }
        const int small = nu < e->lm_n ? nu : e->lm_n;
        const int ov = small ? shared * 100 / small : 0;
        const bool lm_ok = shared >= 2 && ov >= 40;

        const bool lm_disagree = nu >= 2 && e->lm_n >= 2 && shared == 0;

        bool near = false, veto = false;
        uint32_t d = 0;
        if (has_pos && e->has_pos) {
            d = dist_m(lat, lon, e->lat_e7, e->lon_e7);
            uint32_t r = e->radius_m > radius ? e->radius_m : radius;
            if (r < 100) {
                r = 100;
            }
            near = d <= r + 50;
            veto = d > (uint32_t)e->radius_m + radius + 300;
        }
        const bool ok = !veto && (place_hit || lm_ok || (near && !lm_disagree));
        if (!ok) {
            continue;
        }
        int sc = (place_hit ? 1000 : 0) + ov * 5 + (near ? 100 - (int)(d / 10 > 100 ? 100 : d / 10) : 0);
        if (sc > best_sc) {
            best_sc = sc;
            best = e->id;
            best_ov = ov;
        }
    }
    if (overlap_out) {
        *overlap_out = best_ov;
    }
    return best;
}

uint32_t sv_seg_env_match(const uint64_t *units, int n_units, bool has_pos,
                          int32_t lat_e7, int32_t lon_e7, uint16_t radius_m,
                          const uint32_t *places, int n_places, int *overlap_pct)
{
    if (!s_ready) {
        return 0;
    }
    LOCK();
    const uint32_t id = env_match_locked(units, n_units, has_pos, lat_e7, lon_e7, radius_m,
                                         places, n_places, overlap_pct);
    UNLOCK();
    return id;
}

static seg_env_t *env_slot(uint32_t keep_id)
{
    if (s_cat->n < SEG_ENV_MAX) {
        return &s_cat->env[s_cat->n++];
    }
    seg_env_t *v = NULL;
    for (int i = 0; i < s_cat->n; i++) {
        seg_env_t *e = &s_cat->env[i];
        if (e->name[0] || e->id == keep_id) {
            continue;
        }
        bool open = false;
        for (int k = 0; k < SEG_OPEN; k++) {
            open |= s_seg[k].used && s_seg[k].env_id == e->id;
        }
        if (open) {
            continue;
        }
        if (!v || e->last_seq < v->last_seq) {
            v = e;
        }
    }
    if (v) {
        LOGI("environment %08lX forgotten to make room", (unsigned long)v->id);
    }
    return v;
}

static uint32_t mint_id(uint32_t prefer)
{
    uint32_t id = prefer;
    for (int tries = 0; tries < 64; tries++) {
        if (id && !env_find(id)) {
            return id;
        }
        id = RANDOM();
    }
    return 0;
}

static int seg_top_lm(const seg_t *s, const lmt_t *extra, int n_extra, seg_lm_t *out, int max,
                      uint32_t minutes)
{
    EXT_RAM_BSS_ATTR static lmt_t all[SEG_LMT + SL_LM * RING];
    int n = 0;
    for (int k = 0; k < s->lm_n; k++) {
        all[n++] = s->lm[k];
    }
    for (int k = 0; k < n_extra; k++) {
        int j = 0;
        while (j < n && all[j].unit != extra[k].unit) {
            j++;
        }
        if (j < n) {
            all[j].slices = (uint16_t)(all[j].slices + extra[k].slices);
            if (extra[k].rssi > all[j].rssi) {
                all[j].rssi = extra[k].rssi;
            }
        } else if (n < (int)(sizeof(all) / sizeof(all[0]))) {
            all[n++] = extra[k];
        }
    }
    const uint16_t min_sl = minutes >= 3 ? 2 : 1;
    int m = 0;
    for (int pick = 0; pick < max; pick++) {
        int b = -1;
        for (int k = 0; k < n; k++) {
            if (all[k].slices < min_sl) {
                continue;
            }
            if (b < 0 || all[k].slices > all[b].slices ||
                (all[k].slices == all[b].slices && all[k].rssi > all[b].rssi)) {
                b = k;
            }
        }
        if (b < 0) {
            break;
        }
        out[m].unit = all[b].unit;
        out[m].hits = (uint8_t)(all[b].slices > 255 ? 255 : all[b].slices);
        out[m].rssi = all[b].rssi;
        m++;
        all[b].slices = 0;
    }
    return m;
}

static int tail_lm(const seg_t *s, lmt_t *out, int max)
{
    int n = 0;
    for (int i = 0; i < s_ring_n; i++) {
        const slice_t *sl = ring_at(i);
        if (sl->owner != s->seq) {
            continue;
        }
        for (int k = 0; k < sl->lm_n; k++) {
            int j = 0;
            while (j < n && out[j].unit != sl->lm[k].unit) {
                j++;
            }
            if (j < n) {
                out[j].slices++;
                if (sl->lm[k].rssi > out[j].rssi) {
                    out[j].rssi = sl->lm[k].rssi;
                }
            } else if (n < max) {
                out[n++] = (lmt_t){ sl->lm[k].unit, 1, sl->lm[k].rssi };
            }
        }
    }
    return n;
}

static void seg_places_all(const seg_t *s, uint32_t *pl, uint8_t *n)
{
    *n = 0;
    for (int i = 0; i < s->n_places; i++) {
        places_add(pl, n, SEG_PLACES_MAX, s->places[i]);
    }
    for (int i = 0; i < s_ring_n; i++) {
        const slice_t *sl = ring_at(i);
        if (sl->owner != s->seq) {
            continue;
        }
        for (int p = 0; p < sl->n_places; p++) {
            places_add(pl, n, SEG_PLACES_MAX, sl->places[p]);
        }
    }
}

static void env_absorb(const seg_closed_t *c)
{
    seg_env_t *e = env_find(c->env_id);
    if (!e) {
        return;
    }
    e->visits++;
    e->total_s += c->dur_s;
    e->last_seq = c->seq;
    if (c->start_utc) {
        if (!e->first_utc) {
            e->first_utc = c->start_utc;
        }
        e->last_utc = c->start_utc + c->dur_s;
    }
    if (c->area) {
        e->area = 1;
    }
    if (c->has_pos) {
        if (!e->has_pos) {
            e->has_pos = 1;
            e->lat_e7 = c->lat_e7;
            e->lon_e7 = c->lon_e7;
        } else {

            const int w = e->visits < 8 ? e->visits : 8;
            e->lat_e7 += (c->lat_e7 - e->lat_e7) / w;
            e->lon_e7 += (c->lon_e7 - e->lon_e7) / w;
        }
        if (c->radius_m > e->radius_m) {
            e->radius_m = c->radius_m;
        }
    }

    uint32_t pl[SEG_PLACES_MAX];
    uint8_t npl = e->n_places;
    memcpy(pl, e->places, sizeof(pl));
    for (int i = 0; i < c->n_places; i++) {
        places_add(pl, &npl, SEG_PLACES_MAX, c->places[i]);
    }
    memcpy(e->places, pl, sizeof(pl));
    e->n_places = npl;
    for (int k = 0; k < c->n_lm; k++) {
        int j = 0;
        while (j < e->lm_n && e->lm[j].unit != c->lm[k].unit) {
            j++;
        }
        if (j < e->lm_n) {
            if (e->lm[j].hits < 255) {
                e->lm[j].hits++;
            }
            e->lm[j].rssi = (int8_t)((e->lm[j].rssi * 3 + c->lm[k].rssi) / 4);
            continue;
        }
        if (e->lm_n < SEG_LM_MAX) {
            e->lm[e->lm_n++] = (seg_lm_t){ c->lm[k].unit, 1, c->lm[k].rssi };
            continue;
        }

        int w = -1;
        for (int q = 0; q < e->lm_n; q++) {
            if (e->lm[q].hits <= 1 && (w < 0 || e->lm[q].rssi < e->lm[w].rssi)) {
                w = q;
            }
        }
        if (w >= 0) {
            e->lm[w] = (seg_lm_t){ c->lm[k].unit, 1, c->lm[k].rssi };
        }
    }
    s_cat_dirty = true;
}

static seg_t *seg_new(uint8_t kind, uint32_t start_s)
{
    int i = 0;
    while (i < SEG_OPEN && s_seg[i].used) {
        i++;
    }
    if (i == SEG_OPEN) {
        return NULL;
    }
    seg_t *s = &s_seg[i];
    ag_ent_t *ag = s_agpool[i];
    memset(s, 0, sizeof(*s));
    memset(ag, 0, sizeof(ag_ent_t) * AG_CAP);
    s->ag = ag;
    s->used = true;
    s->seq = s_next_seq++;
    s->kind = kind;
    s->start_s = start_s;
    if (s_in.utc) {
        s->start_utc = s_in.utc - (s_in.now_s - start_s);
    }
    return s;
}

static int seg_index(const seg_t *s)
{
    return (int)(s - s_seg);
}

static void seg_fold_tail(seg_t *s, bool including_open)
{
    const int last = including_open ? s_ring_n : s_ring_n - 1;
    for (int i = 0; i < last; i++) {
        slice_t *sl = ring_at(i);
        if (sl->owner == s->seq) {
            slice_fold(s, sl);
            sl->owner = 0;
            sl->n = 0;
            sl->lm_n = sl->pos_n = sl->n_places = 0;
            sl->crowd = 0;
            memset(sl->e, 0, sizeof(sl->e));
            sl->used = 0;
        }
    }
}

static int dev_cmp(const void *a, const void *b)
{
    const seg_dev_t *x = a, *y = b;
    if (x->src != y->src) {
        return (int)x->src - (int)y->src;
    }
    return memcmp(x->mac, y->mac, 6);
}

static seg_closed_t *seg_build(const seg_t *s, uint32_t end_s)
{
    seg_closed_t *c = ALLOC(sizeof(seg_closed_t));
    if (!c) {
        LOGW("no memory for segment %lu", (unsigned long)s->seq);
        return NULL;
    }
    c->seq = s->seq;
    c->boot = s_boot;
    c->kind = s->kind;

    c->area = s->kind == SEG_VISIT && geo_radius(&s->geo) > SEG_PLACE_R_M;
    c->env_id = s->env_id;
    c->env_new = s->env_new;
    c->start_s = s->start_s;
    c->start_utc = s->start_utc;
    c->dur_s = end_s > s->start_s ? end_s - s->start_s : 0;
    if (s->geo.n) {
        c->has_pos = true;
        if (s->kind == SEG_VISIT) {
            geo_centre(&s->geo, &c->lat_e7, &c->lon_e7);
        } else {
            c->lat_e7 = s->geo.first_lat;
            c->lon_e7 = s->geo.first_lon;
        }
        c->end_lat_e7 = s->geo.last_lat;
        c->end_lon_e7 = s->geo.last_lon;
        const uint32_t r = geo_radius(&s->geo);
        c->radius_m = (uint16_t)(r > 65535 ? 65535 : r);
        c->path_m = s->geo.path_m;
    }
    c->crowd_peak = s->crowd_peak;
    c->crowd_avg_x10 = s->crowd_n ? (uint16_t)(s->crowd_sum * 10 / s->crowd_n) : 0;
    c->n_places = s->n_places;
    memcpy(c->places, s->places, sizeof(c->places));
    c->n_lm = (uint8_t)seg_top_lm(s, NULL, 0, c->lm, SEG_LM_MAX, c->dur_s / 60);
    c->dev_full = s->ag_full;
    c->dev = ALLOC(sizeof(seg_dev_t) * (s->ag_n ? s->ag_n : 1));
    if (c->dev) {
        for (int i = 0; i < AG_CAP && c->n_dev < s->ag_n; i++) {
            const ag_ent_t *e = &s->ag[i];
            if (e->st != E_LIVE) {
                continue;
            }
            seg_dev_t *d = &c->dev[c->n_dev++];
            memcpy(d->mac, e->mac, 6);
            d->src = e->src;
            d->flags = e->flags;
            d->cat = e->cat;
            d->conf = e->conf;
            d->rssi_max = e->rssi;
            d->slices = e->slices;
            d->first_s = e->first_s < s->start_s ? s->start_s : e->first_s;
            d->last_s = e->last_s;
            const char *nm = name_get(e->mac, e->src);
            if (nm) {
                snprintf(d->name, sizeof(d->name), "%s", nm);
            }
        }
        qsort(c->dev, c->n_dev, sizeof(seg_dev_t), dev_cmp);
    }
    return c;
}

static void seg_finalize(seg_t *s)
{
    seg_fold_tail(s, true);
    if (s->kind == SEG_VISIT && !s->env_id && s->end_s - s->start_s >= SEG_VISIT_MIN_S) {

        uint32_t pl[SEG_PLACES_MAX];
        uint8_t npl;
        seg_places_all(s, pl, &npl);
        const uint32_t id = mint_id(npl ? pl[0] : 0);
        seg_env_t *e = id ? env_slot(0) : NULL;
        if (e) {
            memset(e, 0, sizeof(*e));
            e->id = id;
            s->env_id = id;
            s->env_new = true;
            s_cat_dirty = true;
        }
    }

    seg_closed_t *c = seg_build(s, s->end_s);
    if (!c) {
        LOGW("no memory for segment %lu", (unsigned long)s->seq);
    } else {
        if (c->kind == SEG_VISIT && c->env_id) {
            if (c->env_new) {
                seg_env_t *e = env_find(c->env_id);
                if (e && !e->visits && !e->has_pos && c->has_pos) {
                    e->has_pos = 1;
                    e->lat_e7 = c->lat_e7;
                    e->lon_e7 = c->lon_e7;
                }
            }
            env_absorb(c);
        }
        if (s_fin_n == FINQ) {
            LOGW("store is behind: segment %lu dropped", (unsigned long)s_finq[s_fin_head]->seq);
            sv_seg_free(s_finq[s_fin_head]);
            s_fin_head = (s_fin_head + 1) % FINQ;
            s_fin_n--;
        }
        s_finq[(s_fin_head + s_fin_n) % FINQ] = c;
        s_fin_n++;
        LOGI("segment %lu final: %s %lus env %08lX%s, %u devices, %u landmarks, r %u m, path %lu m",
             (unsigned long)c->seq, sv_seg_kind_name(c->kind), (unsigned long)c->dur_s,
             (unsigned long)c->env_id, c->area ? " (area)" : "", (unsigned)c->n_dev,
             (unsigned)c->n_lm, (unsigned)c->radius_m, (unsigned long)c->path_m);
    }
    s_closed_count++;
    const int idx = seg_index(s);
    if (s_prev == idx) {
        s_prev = -1;
    }
    if (s_cur == idx) {
        s_cur = -1;
    }
    s->used = false;
}

static void seg_merge(seg_t *a, seg_t *b)
{
    seg_fold_tail(b, true);
    for (int i = 0; i < AG_CAP; i++) {
        const ag_ent_t *e = &b->ag[i];
        if (e->st == E_LIVE) {
            ag_fold(a, e->mac, e->src, e->flags, e->cat, e->conf, e->rssi, e->slices,
                    e->first_s, e->last_s);
        }
    }
    if (b->ag_full) {
        a->ag_full = true;
    }
    for (int k = 0; k < b->lm_n; k++) {
        lm_fold(a, b->lm[k].unit, b->lm[k].rssi, b->lm[k].slices);
    }
    geo_merge(&a->geo, &b->geo);
    for (int i = 0; i < b->n_places; i++) {
        places_add(a->places, &a->n_places, SEG_PLACES_MAX, b->places[i]);
    }
    if (b->crowd_peak > a->crowd_peak) {
        a->crowd_peak = b->crowd_peak;
    }
    a->crowd_sum += b->crowd_sum;
    a->crowd_n = (uint16_t)(a->crowd_n + b->crowd_n);
    if (b->end_s > a->end_s) {
        a->end_s = b->end_s;
    }
    b->used = false;
    if (s_cur == seg_index(b)) {
        s_cur = -1;
    }
}

static bool settled(const seg_t *s, uint32_t now)
{
    if (s->kind != SEG_VISIT) {
        return true;
    }
    return s->ident == SEG_ID_KNOWN || s->ident == SEG_ID_NEW ||
           now - s->start_s >= SEG_VISIT_MIN_S;
}

static uint32_t clamp_boundary(const seg_t *c, uint32_t t, uint32_t now)
{
    uint32_t lo = c->start_s + 1;
    for (int i = 0; i < s_ring_n; i++) {
        const slice_t *sl = ring_at(i);
        if (sl->owner == c->seq) {
            if (sl->t0 > lo) {
                lo = sl->t0;
            }
            break;
        }
    }
    if (s_ring_n && ring_at(0)->owner != c->seq && ring_at(0)->t0 > lo) {
        lo = ring_at(0)->t0;
    }
    if (t < lo) {
        t = lo;
    }
    if (t > now) {
        t = now;
    }
    return t;
}

static void boundary(uint32_t t, uint8_t kind, const char *why)
{
    seg_t *c = &s_seg[s_cur];
    const uint32_t now = s_in.now_s;
    t = clamp_boundary(c, t, now);

    seg_t *n = seg_new(kind, t);
    if (!n) {
        LOGW("no segment slot");
        return;
    }

    for (int i = 0; i < s_ring_n; i++) {
        slice_t *sl = ring_at(i);
        if (sl->owner == c->seq && sl->t0 + SEG_SLICE_S / 2 > t) {
            sl->owner = n->seq;
        }
    }

    EXT_RAM_BSS_ATTR static pos_t early[SL_POS * RING], late[SL_POS * RING];
    int n_early = 0, n_late = 0;
    for (int i = 0; i < s_ring_n; i++) {
        slice_t *sl = ring_at(i);
        const bool to_n = sl->owner == n->seq, to_c = sl->owner == c->seq;
        if (!to_n && !to_c) {
            continue;
        }
        int keep = 0;
        for (int p = 0; p < sl->pos_n; p++) {
            const bool after = sl->pos[p].t >= t;
            if (to_n && !after) {
                early[n_early++] = sl->pos[p];
            } else if (to_c && after) {
                late[n_late++] = sl->pos[p];
            } else {
                sl->pos[keep++] = sl->pos[p];
            }
        }
        sl->pos_n = (uint8_t)keep;
        if (t < sl->t0 || t >= sl->t0 + SEG_SLICE_S) {
            continue;
        }
        const uint32_t cut = t - sl->t0;
        seg_t *other = to_n ? c : n;
        for (int k = 0; k < SL_CAP; k++) {
            sl_ent_t *e = &sl->e[k];
            if (e->st != E_LIVE) {
                continue;
            }
            const bool before = e->first_off < cut, after = e->last_off >= cut;

            if (to_n && before) {
                ag_fold(other, e->mac, e->src, e->flags, e->cat, e->conf, e->rssi, 1,
                        sl->t0 + e->first_off,
                        sl->t0 + (after ? cut - 1 : e->last_off));
                if (!after) {
                    e->st = E_TOMB;
                    sl->n--;
                } else {
                    e->first_off = (uint8_t)cut;
                }
            } else if (to_c && after) {
                ag_fold(other, e->mac, e->src, e->flags, e->cat, e->conf, e->rssi, 1,
                        sl->t0 + (before ? cut : e->first_off), sl->t0 + e->last_off);
                if (!before) {
                    e->st = E_TOMB;
                    sl->n--;
                } else {
                    e->last_off = (uint8_t)(cut ? cut - 1 : 0);
                }
            }
        }
    }
    for (int p = 0; p < n_late; p++) {
        geo_add(&n->geo, late[p].lat, late[p].lon);
    }
    seg_fold_tail(c, true);
    for (int p = 0; p < n_early; p++) {
        geo_add(&c->geo, early[p].lat, early[p].lon);
    }
    c->end_s = t;
    c->closed = true;
    LOGI("boundary %s: %s %lu (%lus) -> %s %lu, backdated %lus",
         why, sv_seg_kind_name(c->kind), (unsigned long)c->seq,
         (unsigned long)(t - c->start_s), sv_seg_kind_name(kind),
         (unsigned long)n->seq, (unsigned long)(now - t));

    const int ci = seg_index(c), ni = seg_index(n);
    s_cur = ni;

    if (c->kind == SEG_VISIT && s_prev >= 0 && !settled(c, t) && kind != SEG_VISIT) {
        seg_t *p = &s_seg[s_prev];
        LOGI("visit %lu (%lus) folded into %s %lu", (unsigned long)c->seq,
             (unsigned long)(c->end_s - c->start_s), sv_seg_kind_name(p->kind),
             (unsigned long)p->seq);
        seg_merge(p, c);
        if (p->kind == kind) {

            for (int i = 0; i < s_ring_n; i++) {
                slice_t *sl = ring_at(i);
                if (sl->owner == n->seq) {
                    sl->owner = p->seq;
                }
            }
            seg_merge(p, n);
            s_next_seq--;
            p->closed = false;
            s_cur = s_prev;
            s_prev = -1;
            return;
        }
        p->end_s = t;
        seg_finalize(p);
    } else {
        if (s_prev >= 0) {
            seg_finalize(&s_seg[s_prev]);
        }
        if (c->kind == SEG_VISIT || kind != SEG_VISIT) {

            seg_finalize(&s_seg[ci]);
        } else {
            s_prev = ci;
        }
    }
    s_cur = ni;
    event(kind == SEG_DRIVE ? SEG_EV_DRIVE : kind == SEG_WALK ? SEG_EV_WALK : SEG_EV_ARRIVED,
          n);
}

static void identify(seg_t *s, uint32_t now)
{
    if (s->kind != SEG_VISIT || s->ident != SEG_ID_PENDING) {
        return;
    }
    EXT_RAM_BSS_ATTR static lmt_t tl[SL_LM * RING];
    const int ntl = tail_lm(s, tl, (int)(sizeof(tl) / sizeof(tl[0])));
    seg_lm_t top[SEG_LM_MAX];
    const int nt = seg_top_lm(s, tl, ntl, top, SEG_LM_MAX, (now - s->start_s) / 60);
    uint64_t units[SEG_LM_MAX];
    for (int i = 0; i < nt; i++) {
        units[i] = top[i].unit;
    }
    geo_t g;
    seg_geo(s, &g);
    int32_t lat = 0, lon = 0;
    geo_centre(&g, &lat, &lon);
    uint32_t pl[SEG_PLACES_MAX];
    uint8_t npl;
    seg_places_all(s, pl, &npl);

    if (!nt && !g.n && !npl) {
        return;
    }
    int ov = 0;
    const uint32_t id = env_match_locked(units, nt, g.n > 0, lat, lon,
                                         (uint16_t)geo_radius(&g), pl, npl, &ov);
    if (id) {
        const seg_env_t *e = env_find(id);
        s->ident = SEG_ID_KNOWN;
        s->env_id = id;
        memcpy(s->env_name, e->name, SEG_ENV_NAME);
        s->env_visits = e->visits;
        LOGI("visit %lu is %08lX (%s), visit %u, landmark overlap %d%%",
             (unsigned long)s->seq, (unsigned long)id, e->name[0] ? e->name : "unnamed",
             (unsigned)e->visits + 1, ov);
        event(SEG_EV_KNOWN, s);
        return;
    }
    if (now - s->start_s < SEG_VISIT_MIN_S) {
        return;
    }

    const uint32_t nid = mint_id(npl ? pl[0] : 0);
    seg_env_t *e = nid ? env_slot(s->env_id) : NULL;
    if (!e) {
        LOGW("every environment is named: not remembering this one");
        return;
    }
    memset(e, 0, sizeof(*e));
    e->id = nid;
    if (g.n) {
        e->has_pos = 1;
        e->lat_e7 = lat;
        e->lon_e7 = lon;
    }

    for (int i = 0; i < nt && e->lm_n < SEG_LM_MAX; i++) {
        e->lm[e->lm_n++] = (seg_lm_t){ top[i].unit, 1, top[i].rssi };
    }
    {
        uint32_t epl[SEG_PLACES_MAX];
        uint8_t en = 0;
        for (int i = 0; i < npl; i++) {
            places_add(epl, &en, SEG_PLACES_MAX, pl[i]);
        }
        memcpy(e->places, epl, sizeof(uint32_t) * en);
        e->n_places = en;
    }
    s_cat_dirty = true;
    s->ident = SEG_ID_NEW;
    s->env_id = nid;
    s->env_new = true;
    s->env_visits = 0;
    LOGI("visit %lu is new: environment %08lX (%d landmarks, %s)", (unsigned long)s->seq,
         (unsigned long)nid, nt, g.n ? "with position" : "no position");
    event(SEG_EV_NEW, s);
}

static uint16_t crowd_close(void)
{
    const uint16_t n = s_crowd_n;
    memset(s_crowd, 0, sizeof(uint32_t) * CROWD_CAP);
    s_crowd_n = 0;
    return n;
}

static void refresh_estimates(seg_t *s)
{
    uint16_t dev = s->ag_n, fl = 0;
    for (int i = 0; i < AG_CAP; i++) {
        if (s->ag[i].st == E_LIVE && (s->ag[i].flags & SEG_OF_FLAGGED)) {
            fl++;
        }
    }
    for (int i = 0; i < s_ring_n; i++) {
        const slice_t *sl = ring_at(i);
        if (sl->owner != s->seq) {
            continue;
        }
        for (int k = 0; k < SL_CAP; k++) {
            const sl_ent_t *e = &sl->e[k];
            if (e->st != E_LIVE || ag_find(s, e->mac, e->src, false)) {
                continue;
            }

            bool dup = false;
            for (int j = 0; j < i && !dup; j++) {
                slice_t *o = ring_at(j);
                dup = o->owner == s->seq && sl_find(o, e->mac, e->src, false);
            }
            if (!dup) {
                dev++;
                if (e->flags & SEG_OF_FLAGGED) {
                    fl++;
                }
            }
        }
    }
    s->dev_est = dev;
    s->flag_est = fl;
}

static void slice_roll(uint32_t now)
{
    slice_t *open = open_slice();
    if (open) {
        open->crowd = crowd_close();
    }
    if (s_ring_n == RING) {

        slice_t *old = ring_at(0);
        const int oi = seg_by_seq(old->owner);
        if (oi >= 0) {
            slice_fold(&s_seg[oi], old);
        }
        s_ring_head = (s_ring_head + 1) % RING;
        s_ring_n--;
    }
    slice_t *sl = s_ringbuf[(s_ring_head + s_ring_n) % RING];
    slice_clear(sl, now, s_cur >= 0 ? s_seg[s_cur].seq : 0);
    s_ring_n++;
}

static void timeline(const seg_input_t *in)
{
    seg_t *c = &s_seg[s_cur];
    const uint8_t m = in->motion;
    const uint32_t now = in->now_s;
    const bool entered_walk = m == SV_MOTION_WALKING && s_last_motion != SV_MOTION_WALKING;
    const bool lost = m == SV_MOTION_UNKNOWN && s_last_motion != SV_MOTION_UNKNOWN;
    s_last_motion = m;

    switch (c->kind) {
    case SEG_VISIT: {
        if (m == SV_MOTION_DRIVING) {
            boundary(in->motion_onset_s, SEG_DRIVE, "driving");
            return;
        }
        geo_t g;
        seg_geo(c, &g);
        int32_t clat, clon;
        geo_centre(&g, &clat, &clon);
        if (m == SV_MOTION_WALKING && in->fix && g.n) {

            if (entered_walk || !c->walk_armed) {
                c->walk_armed = true;
                const uint32_t r = geo_radius(&g);
                c->walk_r0 = r > SEG_PLACE_R_M ? r : SEG_PLACE_R_M;
                c->t_inside = in->motion_onset_s;
            }
            const uint32_t d = dist_m(clat, clon, in->lat_e7, in->lon_e7);
            if (d <= c->walk_r0) {
                c->t_inside = now;
            }
            if (d > SEG_AREA_R_M) {
                const uint32_t t = c->t_inside > in->motion_onset_s ? c->t_inside
                                                                     : in->motion_onset_s;
                boundary(t, SEG_WALK, "left the region on foot");
                return;
            }
        } else if (m != SV_MOTION_WALKING) {
            c->walk_armed = false;
        }

        if (!c->first_place) {
            c->first_place = in->place_id;
        }
        if (!c->area && in->place_id) {
            if (in->place_id != c->first_place) {
                if (c->pend_place != in->place_id) {
                    c->pend_place = in->place_id;
                    c->pend_since = now;
                } else if (now - c->pend_since >= SEG_PLACE_SWITCH_S) {
                    const uint32_t t = c->pend_since;
                    c->pend_place = 0;
                    boundary(t, SEG_VISIT, "a different place");
                    return;
                }
            } else {
                c->pend_place = 0;
            }
        }

        const uint32_t r = geo_radius(&g);
        if (!c->area && r > SEG_PLACE_R_M && m != SV_MOTION_WALKING) {
            c->area = true;
            if (!c->area_told) {
                c->area_told = true;
                LOGI("visit %lu is an area now (%lu m)", (unsigned long)c->seq,
                     (unsigned long)r);
                event(SEG_EV_AREA, c);
            }
        }
        break;
    }
    case SEG_WALK:
        if (m == SV_MOTION_DRIVING) {
            boundary(in->motion_onset_s, SEG_DRIVE, "driving");
            return;
        }
        if (m == SV_MOTION_STILL) {
            boundary(in->motion_onset_s, SEG_VISIT, "stopped");
            return;
        }
        if (lost) {
            boundary(now > LOST_S ? now - LOST_S : 0, SEG_VISIT, "went indoors");
            return;
        }

        if (in->fix && now - c->start_s >= SEG_WANDER_S && now - s_last_pos_s == 0) {
            const uint32_t since = now - SEG_WANDER_S;
            int64_t sl_ = 0, sn_ = 0;
            int n = 0;
            for (int i = 0; i < s_ring_n; i++) {
                const slice_t *sl = ring_at(i);
                if (sl->owner != c->seq) continue;
                for (int p = 0; p < sl->pos_n; p++) {
                    if (sl->pos[p].t >= since) {
                        sl_ += sl->pos[p].lat;
                        sn_ += sl->pos[p].lon;
                        n++;
                    }
                }
            }
            if (n >= (SEG_WANDER_S / SEG_POS_EVERY_S) * 2 / 3) {
                const int32_t clat = (int32_t)(sl_ / n), clon = (int32_t)(sn_ / n);
                bool inside = true;
                for (int i = 0; i < s_ring_n && inside; i++) {
                    const slice_t *sl = ring_at(i);
                    if (sl->owner != c->seq) continue;
                    for (int p = 0; p < sl->pos_n; p++) {
                        if (sl->pos[p].t >= since &&
                            dist_m(clat, clon, sl->pos[p].lat, sl->pos[p].lon) > SEG_WANDER_R_M) {
                            inside = false;
                            break;
                        }
                    }
                }
                if (inside) {
                    boundary(since, SEG_VISIT, "wandering one area");
                    return;
                }
            }
        }
        break;
    case SEG_DRIVE:
        if (m == SV_MOTION_STILL || m == SV_MOTION_WALKING) {
            boundary(in->motion_onset_s, SEG_VISIT, "stopped driving");
            return;
        }
        if (lost) {
            boundary(now > LOST_S ? now - LOST_S : 0, SEG_VISIT, "lost the fix");
            return;
        }
        break;
    }
}

bool sv_seg_init(uint16_t boot, uint32_t next_seq)
{
#ifndef SV_SEG_HOST
    if (!s_mx) {
        s_mx = xSemaphoreCreateMutex();
    }
#endif
    if (!s_cat) {
        s_cat = ALLOC(sizeof(seg_catalog_t));
        s_names = ALLOC(sizeof(name_ent_t) * NAME_CAP);
        s_crowd = ALLOC(sizeof(uint32_t) * CROWD_CAP);
        for (int i = 0; i < RING; i++) {
            s_ringbuf[i] = ALLOC(sizeof(slice_t));
            if (!s_ringbuf[i]) {
                return false;
            }
        }
        for (int i = 0; i < SEG_OPEN; i++) {
            s_agpool[i] = ALLOC(sizeof(ag_ent_t) * AG_CAP);
            if (!s_agpool[i]) {
                return false;
            }
        }
        if (!s_cat || !s_names || !s_crowd) {
            return false;
        }
        s_cat->magic = SEG_CATALOG_MAGIC;
        s_cat->ver = SEG_CATALOG_VER;
    }
    LOCK();
    s_boot = boot;
    s_next_seq = next_seq ? next_seq : 1;
    s_ready = true;
    UNLOCK();
    LOGI("timeline ready: boot %u, next segment %lu, %u B tables", (unsigned)boot,
         (unsigned long)s_next_seq,
         (unsigned)(sizeof(slice_t) * RING + sizeof(ag_ent_t) * AG_CAP * SEG_OPEN +
                    sizeof(name_ent_t) * NAME_CAP + sizeof(seg_catalog_t)));
    return true;
}

void sv_seg_reset(void)
{
    LOCK();
    memset(s_seg, 0, sizeof(s_seg));
    s_cur = s_prev = -1;
    s_ring_head = s_ring_n = 0;
    s_ev_head = s_ev_n = 0;
    while (s_fin_n) {
        sv_seg_free(s_finq[s_fin_head]);
        s_fin_head = (s_fin_head + 1) % FINQ;
        s_fin_n--;
    }
    s_fin_head = 0;
    if (s_names) {
        memset(s_names, 0, sizeof(name_ent_t) * NAME_CAP);
    }
    s_names_used = 0;
    if (s_crowd) {
        memset(s_crowd, 0, sizeof(uint32_t) * CROWD_CAP);
    }
    s_crowd_n = 0;
    if (s_cat) {
        memset(s_cat->env, 0, sizeof(s_cat->env));
        s_cat->n = 0;
    }
    s_last_pos_s = 0;
    s_last_motion = SV_MOTION_UNKNOWN;
    s_closed_count = 0;
    memset(&s_in, 0, sizeof(s_in));
    UNLOCK();
}

void sv_seg_obs(const seg_obs_t *o)
{
    if (!s_ready || !o || !o->mac) {
        return;
    }
    LOCK();
    slice_t *sl = open_slice();
    if (sl) {
        sl_ent_t *e = sl_find(sl, o->mac, o->src, true);
        if (e) {
            const uint32_t off = s_in.now_s > sl->t0 ? s_in.now_s - sl->t0 : 0;
            const uint8_t o8 = (uint8_t)(off > 255 ? 255 : off);
            if (e->rssi == -128) {
                e->first_off = o8;
            }
            e->last_off = o8;
            e->flags |= o->flags;
            if (o->rssi > e->rssi) {
                e->rssi = o->rssi;
            }
            if ((o->flags & SEG_OF_FLAGGED) && o->conf >= e->conf) {
                e->cat = o->cat;
                e->conf = o->conf;
            }
        }
        if ((o->flags & SEG_OF_LANDMARK) && o->unit) {
            int k = 0;
            while (k < sl->lm_n && sl->lm[k].unit != o->unit) {
                k++;
            }
            if (k < sl->lm_n) {
                if (o->rssi > sl->lm[k].rssi) {
                    sl->lm[k].rssi = o->rssi;
                }
            } else if (sl->lm_n < SL_LM) {
                sl->lm[sl->lm_n].unit = o->unit;
                sl->lm[sl->lm_n].rssi = o->rssi;
                sl->lm_n++;
            }
        }
    }
    name_put(o->mac, o->src, o->name);
    UNLOCK();
}

void sv_seg_crowd(const uint8_t mac[6])
{
    if (!s_ready || !mac) {
        return;
    }
    uint32_t h = mix(mac, 6, 2166136261u);
    if (!h) {
        h = 1;
    }
    LOCK();
    uint32_t i = h & (CROWD_CAP - 1);
    for (int probe = 0; probe < CROWD_CAP; probe++) {
        if (s_crowd[i] == h) {
            break;
        }
        if (!s_crowd[i]) {
            if (s_crowd_n < CROWD_CAP * 3 / 4) {
                s_crowd[i] = h;
                s_crowd_n++;
            }
            break;
        }
        i = (i + 1) & (CROWD_CAP - 1);
    }
    UNLOCK();
}

static void rekey_slice(slice_t *sl, const uint8_t o[6], const uint8_t n[6], uint8_t src)
{
    sl_ent_t *e = sl_find(sl, o, src, false);
    if (!e) {
        return;
    }
    const sl_ent_t old = *e;
    e->st = E_TOMB;
    sl->n--;
    sl_ent_t *d = sl_find(sl, n, src, true);
    if (d) {
        if (d->rssi == -128 || old.first_off < d->first_off) {
            d->first_off = old.first_off;
        }
        if (old.last_off > d->last_off) {
            d->last_off = old.last_off;
        }
        d->flags |= old.flags;
        if (old.rssi > d->rssi) d->rssi = old.rssi;
        if (old.conf >= d->conf) {
            d->cat = old.cat;
            d->conf = old.conf;
        }
    }
}

static void rekey_ag(seg_t *s, const uint8_t o[6], const uint8_t n[6], uint8_t src)
{
    ag_ent_t *e = ag_find(s, o, src, false);
    if (!e) {
        return;
    }
    const ag_ent_t old = *e;
    e->st = E_TOMB;
    s->ag_n--;
    ag_fold(s, n, src, old.flags, old.cat, old.conf, old.rssi, old.slices, old.first_s,
            old.last_s);
}

void sv_seg_rekey(const uint8_t old_mac[6], const uint8_t new_mac[6], uint8_t src)
{
    if (!s_ready) {
        return;
    }
    LOCK();
    for (int i = 0; i < s_ring_n; i++) {
        rekey_slice(ring_at(i), old_mac, new_mac, src);
    }
    for (int i = 0; i < SEG_OPEN; i++) {
        if (s_seg[i].used) {
            rekey_ag(&s_seg[i], old_mac, new_mac, src);
        }
    }
    const char *nm = name_get(old_mac, src);
    if (nm) {
        char keep[SEG_NAME_LEN + 1];
        snprintf(keep, sizeof(keep), "%s", nm);
        name_put(new_mac, src, keep);
    }
    UNLOCK();
}

static seg_closed_t *pop_final(void)
{
    if (!s_fin_n) {
        return NULL;
    }
    seg_closed_t *c = s_finq[s_fin_head];
    s_fin_head = (s_fin_head + 1) % FINQ;
    s_fin_n--;
    return c;
}

seg_closed_t *sv_seg_step(const seg_input_t *in)
{
    if (!s_ready) {
        return NULL;
    }
    LOCK();
    if (in) {
        s_in = *in;
        const uint32_t now = in->now_s;
        if (s_cur < 0) {

            seg_t *s = seg_new(in->motion == SV_MOTION_DRIVING ? SEG_DRIVE : SEG_VISIT, now);
            s_cur = seg_index(s);
            s_last_motion = in->motion;
            if (!s_ring_n) {
                slice_roll(now);
            }
            for (int i = 0; i < s_ring_n; i++) {
                if (!ring_at(i)->owner) {
                    ring_at(i)->owner = s->seq;
                }
            }
            event(s->kind == SEG_DRIVE ? SEG_EV_DRIVE : SEG_EV_ARRIVED, s);
        }
        seg_t *c = &s_seg[s_cur];
        if (!c->start_utc && in->utc) {
            c->start_utc = in->utc - (now - c->start_s);
        }
        slice_t *sl = open_slice();
        bool rolled = false;
        if (!sl || now - sl->t0 >= SEG_SLICE_S) {
            slice_roll(now);
            sl = open_slice();
            rolled = true;
        }
        if (in->fix && (in->lat_e7 || in->lon_e7) && now - s_last_pos_s >= SEG_POS_EVERY_S) {
            s_last_pos_s = now;
            if (sl->pos_n < SL_POS) {
                sl->pos[sl->pos_n++] = (pos_t){ in->lat_e7, in->lon_e7, now };
            } else {
                sl->pos[SL_POS - 1] = (pos_t){ in->lat_e7, in->lon_e7, now };
            }
        }
        if (in->place_id) {
            places_add(sl->places, &sl->n_places, SL_PLACES, in->place_id);
        }
        timeline(in);
        if (s_cur >= 0) {
            c = &s_seg[s_cur];
            sl = open_slice();
            if (sl && sl->owner != c->seq) {
                sl->owner = c->seq;
            }
            if (rolled) {
                identify(c, now);
                refresh_estimates(c);
            }

            if (s_prev >= 0 && settled(c, now)) {
                seg_t *p = &s_seg[s_prev];
                seg_finalize(p);
            }
        }
    }
    seg_closed_t *out = pop_final();
    UNLOCK();
    return out;
}

void sv_seg_flush(uint32_t now_s, uint32_t utc)
{
    if (!s_ready) {
        return;
    }
    LOCK();
    s_in.now_s = now_s;
    s_in.utc = utc;
    if (s_prev >= 0) {
        seg_finalize(&s_seg[s_prev]);
    }
    if (s_cur >= 0) {
        seg_t *c = &s_seg[s_cur];
        c->end_s = now_s;
        seg_finalize(c);
    }
    s_ring_n = 0;
    s_ring_head = 0;
    UNLOCK();
}

seg_closed_t *sv_seg_snapshot(void)
{
    if (!s_ready) {
        return NULL;
    }
    ag_ent_t *ag = ALLOC(sizeof(ag_ent_t) * AG_CAP);
    if (!ag) {
        return NULL;
    }
    seg_closed_t *c = NULL;
    LOCK();
    if (s_cur >= 0) {

        EXT_RAM_BSS_ATTR static seg_t tmp;
        tmp = s_seg[s_cur];
        memcpy(ag, tmp.ag, sizeof(ag_ent_t) * AG_CAP);
        tmp.ag = ag;
        for (int i = 0; i < s_ring_n; i++) {
            slice_t *sl = ring_at(i);
            if (sl->owner == tmp.seq) {
                slice_fold(&tmp, sl);
            }
        }
        c = seg_build(&tmp, s_in.now_s);
        if (c) {
            c->open = true;
        }
    }
    UNLOCK();
    free(ag);
    return c;
}

void sv_seg_free(seg_closed_t *c)
{
    if (!c) {
        return;
    }
    free(c->dev);
    free(c);
}

void sv_seg_now(seg_now_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!s_ready) {
        return;
    }
    LOCK();
    out->closed = s_closed_count;
    if (s_cur >= 0) {
        seg_t *c = &s_seg[s_cur];
        out->seq = c->seq;
        out->kind = c->kind;
        out->ident = c->ident;
        out->area = c->area;
        out->env_id = c->env_id;
        if (c->env_id) {
            const seg_env_t *e = env_find(c->env_id);
            if (e) {
                memcpy(c->env_name, e->name, SEG_ENV_NAME);
            }
        }
        memcpy(out->env_name, c->env_name, SEG_ENV_NAME);
        out->env_visits = c->env_visits;
        out->start_s = c->start_s;
        out->start_utc = c->start_utc;
        out->dur_s = s_in.now_s > c->start_s ? s_in.now_s - c->start_s : 0;
        geo_t g;
        seg_geo(c, &g);
        out->path_m = g.path_m;
        const uint32_t r = geo_radius(&g);
        out->radius_m = (uint16_t)(r > 65535 ? 65535 : r);
        out->devices = c->dev_est;
        out->flagged = c->flag_est;
        out->crowd_peak = c->crowd_peak;
    }
    UNLOCK();
}

bool sv_seg_event(seg_event_rec_t *out)
{
    if (!s_ready) {
        return false;
    }
    LOCK();
    const bool have = s_ev_n > 0;
    if (have) {
        *out = s_evq[s_ev_head];
        s_ev_head = (s_ev_head + 1) % EVQ;
        s_ev_n--;
    }
    UNLOCK();
    return have;
}

int sv_seg_env_list(seg_env_t *out, int max)
{
    if (!s_ready) {
        return 0;
    }
    LOCK();
    int n = s_cat->n < max ? s_cat->n : max;
    memcpy(out, s_cat->env, sizeof(seg_env_t) * (size_t)n);
    UNLOCK();
    return n;
}

bool sv_seg_env_get(uint32_t id, seg_env_t *out)
{
    if (!s_ready) {
        return false;
    }
    LOCK();
    const seg_env_t *e = env_find(id);
    if (e) {
        *out = *e;
    }
    UNLOCK();
    return e != NULL;
}

bool sv_seg_env_name(uint32_t id, const char *name)
{
    if (!s_ready) {
        return false;
    }
    LOCK();
    seg_env_t *e = env_find(id);
    if (e) {
        size_t j = 0;
        for (size_t i = 0; name && name[i] && j + 1 < SEG_ENV_NAME; i++) {
            const unsigned char ch = (unsigned char)name[i];
            e->name[j++] = (ch >= 0x20 && ch < 0x7F && ch != '"' && ch != '\\') ? (char)ch : '_';
        }
        e->name[j] = 0;
        s_cat_dirty = true;
        for (int i = 0; i < SEG_OPEN; i++) {
            if (s_seg[i].used && s_seg[i].env_id == id) {
                memcpy(s_seg[i].env_name, e->name, SEG_ENV_NAME);
            }
        }
    }
    UNLOCK();
    return e != NULL;
}

bool sv_seg_env_forget(uint32_t id)
{
    if (!s_ready) {
        return false;
    }
    LOCK();
    bool done = false;
    for (int i = 0; i < s_cat->n; i++) {
        if (s_cat->env[i].id == id) {
            memmove(&s_cat->env[i], &s_cat->env[i + 1],
                    sizeof(seg_env_t) * (size_t)(s_cat->n - i - 1));
            s_cat->n--;
            s_cat_dirty = true;
            done = true;
            break;
        }
    }
    UNLOCK();
    return done;
}

bool sv_seg_catalog_export(seg_catalog_t *out, bool force)
{
    if (!s_ready) {
        return false;
    }
    LOCK();
    const bool go = force || s_cat_dirty;
    if (go) {
        s_cat->gen++;
        *out = *s_cat;
        s_cat_dirty = false;
    }
    UNLOCK();
    return go;
}

void sv_seg_catalog_import(const seg_catalog_t *in)
{
    if (!s_ready || !in || in->magic != SEG_CATALOG_MAGIC || in->ver != SEG_CATALOG_VER ||
        in->n > SEG_ENV_MAX) {
        return;
    }
    LOCK();
    *s_cat = *in;
    s_cat_dirty = false;
    UNLOCK();
}
