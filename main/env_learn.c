#include "env_learn.h"
#include "sc_nvs.h"
#include "esp_attr.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "esp_log.h"
#include "nvs.h"
#include "infra_cluster.h"
#include "sc_motion.h"
#include "esp_timer.h"

static const char *TAG = "sc_env";

#define ENV_NVS_NS      "envlearn"
#define ENV_NVS_BLOB    "envs"
#define ENV_NVS_ON      "on"

#define WIN_MAX            48
#define ENV_MIN_UNITS      2
#define ENV_MATCH_PCT      35
#define ENV_MIN_DISTINCT   2
#define ENV_KNOWN_MIN      3

#define LM_CONFIRM_SCANS   3
#define LM_PRUNE_AFTER     6
#define LM_PRUNE_PCT       15

#ifndef ENV_DUP_MIN_PCT
#define ENV_DUP_MIN_PCT    10
#endif

#define ENV_SCHEMA_VER     4
#define ENV_MAGIC          0xE7

typedef struct __attribute__((packed)) {
    uint64_t unit;
    uint16_t hits;
    uint8_t  scans_seen;
    uint8_t  flags;

    int8_t   rssi_typ;
    char     name[ENV_LM_NAME];
} landmark_t;

typedef struct __attribute__((packed)) {
    landmark_t lm[ENV_LM_MAX];
    uint8_t    lm_count;
    uint8_t    quality;
    char       label[ENV_LABEL_MAX];
    uint32_t   scans;
    uint32_t   born_boot;
    uint32_t   last_seq;

    int8_t     parent;
} place_t;

typedef struct {
    uint64_t unit;
    uint16_t cnt;
    int8_t   rssi;
    char     name[ENV_LM_NAME];
} win_unit_t;

static struct {
    place_t  places[ENV_MAX];
    uint8_t  count;
    int8_t   cur;
    uint8_t  sim;
    bool     known;
    bool     is_new;
    uint32_t seq;
    uint32_t born_boot;
} P = { .cur = -1 };

static struct {
    bool    active;
    int8_t  target;
    uint8_t want, done;
    bool    reposition;
    bool    fresh;
    char    label[ENV_LABEL_MAX];
} L = { .target = -1 };

static EXT_RAM_BSS_ATTR win_unit_t s_win[WIN_MAX];
static int        s_win_n;
static bool       s_win_open;

static uint16_t env_crc16(const uint8_t *d, size_t n)
{
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)d[i] << 8;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

#define ENV_BLOB_MAX  (16 + ENV_MAX * (32 + ENV_LM_MAX * sizeof(landmark_t)))

static void put_u8 (uint8_t *b, size_t *o, uint8_t v)  { b[(*o)++] = v; }
static void put_u32(uint8_t *b, size_t *o, uint32_t v)
{
    b[(*o)++] = (uint8_t)(v);       b[(*o)++] = (uint8_t)(v >> 8);
    b[(*o)++] = (uint8_t)(v >> 16); b[(*o)++] = (uint8_t)(v >> 24);
}
static uint8_t  get_u8 (const uint8_t *b, size_t *o) { return b[(*o)++]; }
static uint32_t get_u32(const uint8_t *b, size_t *o)
{
    uint32_t v = (uint32_t)b[*o] | ((uint32_t)b[*o + 1] << 8) |
                 ((uint32_t)b[*o + 2] << 16) | ((uint32_t)b[*o + 3] << 24);
    *o += 4; return v;
}

static void persist_save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(ENV_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;

    uint8_t *b = calloc(1, ENV_BLOB_MAX);
    if (!b) { nvs_close(h); return; }

    size_t o = 0;
    put_u8(b, &o, ENV_MAGIC);
    put_u8(b, &o, ENV_SCHEMA_VER);
    put_u8(b, &o, P.count);
    put_u8(b, &o, (uint8_t)P.cur);
    put_u32(b, &o, P.seq);

    for (int i = 0; i < P.count; i++) {
        const place_t *pl = &P.places[i];
        uint8_t n = pl->lm_count > ENV_LM_MAX ? ENV_LM_MAX : pl->lm_count;
        put_u8(b, &o, n);
        put_u8(b, &o, pl->quality);
        put_u8(b, &o, (uint8_t)pl->parent);
        memcpy(b + o, pl->label, ENV_LABEL_MAX); o += ENV_LABEL_MAX;
        put_u32(b, &o, pl->scans);
        put_u32(b, &o, pl->born_boot);
        put_u32(b, &o, pl->last_seq);
        memcpy(b + o, pl->lm, n * sizeof(landmark_t));
        o += n * sizeof(landmark_t);
    }

    uint16_t crc = env_crc16(b, o);
    b[o++] = (uint8_t)crc; b[o++] = (uint8_t)(crc >> 8);

    esp_err_t err = nvs_set_blob(h, ENV_NVS_BLOB, b, o);
    if (err == ESP_OK) err = nvs_commit(h);
    if (err != ESP_OK)
        ESP_LOGE(TAG, "environment persist FAILED (%s) — places will not survive "
                      "a reboot; nvs partition is %u B and this blob is %u B",
                 esp_err_to_name(err), (unsigned)0x6000, (unsigned)o);
    nvs_close(h);
    free(b);
}

static void persist_load(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(ENV_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;

    uint8_t *b = calloc(1, ENV_BLOB_MAX);
    if (!b) { nvs_close(h); return; }
    size_t sz = ENV_BLOB_MAX;
    esp_err_t e = nvs_get_blob(h, ENV_NVS_BLOB, b, &sz);
    nvs_close(h);
    if (e != ESP_OK || sz < 10) { free(b); return; }

    uint16_t want = env_crc16(b, sz - 2);
    uint16_t got  = (uint16_t)(b[sz - 2] | ((uint16_t)b[sz - 1] << 8));
    if (want != got) { free(b); return; }

    size_t o = 0;
    if (get_u8(b, &o) != ENV_MAGIC)      { free(b); return; }
    if (get_u8(b, &o) != ENV_SCHEMA_VER) { free(b); return; }
    uint8_t count = get_u8(b, &o);
    (void)get_u8(b, &o);
    uint32_t seq = get_u32(b, &o);
    if (count > ENV_MAX) { free(b); return; }

    place_t *tmp = calloc(ENV_MAX, sizeof(place_t));
    if (!tmp) { free(b); return; }

    #define LOAD_FAIL()  do { free(tmp); free(b); return; } while (0)

    for (int i = 0; i < count; i++) {
        if (o + 3 + ENV_LABEL_MAX + 12 > sz - 2) LOAD_FAIL();
        uint8_t n = get_u8(b, &o);
        if (n > ENV_LM_MAX) LOAD_FAIL();
        tmp[i].quality = get_u8(b, &o);
        tmp[i].parent  = (int8_t)get_u8(b, &o);
        memcpy(tmp[i].label, b + o, ENV_LABEL_MAX); o += ENV_LABEL_MAX;
        tmp[i].label[ENV_LABEL_MAX - 1] = '\0';
        tmp[i].scans     = get_u32(b, &o);
        tmp[i].born_boot = get_u32(b, &o);
        tmp[i].last_seq  = get_u32(b, &o);
        if (o + n * sizeof(landmark_t) > sz - 2) LOAD_FAIL();
        memcpy(tmp[i].lm, b + o, n * sizeof(landmark_t));
        o += n * sizeof(landmark_t);
        tmp[i].lm_count = n;
        if (tmp[i].parent >= (int8_t)count) tmp[i].parent = -1;
    }

    #undef LOAD_FAIL

    P.count = count;
    P.seq   = seq;

    P.cur = -1;
    memcpy(P.places, tmp, ENV_MAX * sizeof(place_t));
    free(tmp);
    free(b);
}

static void label_copy(char *dst, size_t dstsz, const char *src)
{
    size_t i = 0;
    if (!dstsz) return;
    for (; src && src[i] && i + 1 < dstsz; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c > 0x7e || c == '"' || c == '\\') ? ' ' : (char)c;
    }
    while (i && dst[i - 1] == ' ') i--;
    dst[i] = '\0';
}

static landmark_t *lm_find(place_t *p, uint64_t unit)
{
    for (int i = 0; i < p->lm_count; i++) if (p->lm[i].unit == unit) return &p->lm[i];
    return NULL;
}

static int lm_confirmed(const place_t *p)
{
    int c = 0;
    for (int i = 0; i < p->lm_count; i++) if (p->lm[i].flags & ENV_LM_CONFIRMED) c++;
    return c;
}

static int unit_df(uint64_t unit)
{
    int df = 0;
    for (int i = 0; i < P.count; i++) if (lm_find(&P.places[i], unit)) df++;
    return df;
}

static int unit_weight(uint64_t unit)
{
    int df = unit_df(unit);
    return 100 / (df < 1 ? 1 : df);
}

static int lm_prox(const landmark_t *l)
{
    return l->rssi_typ ? l->rssi_typ : -128;
}

static landmark_t *lm_weakest(place_t *p)
{
    landmark_t *w = NULL;
    for (int i = 0; i < p->lm_count; i++) {
        landmark_t *l = &p->lm[i];
        if (l->flags & ENV_LM_PINNED) continue;
        if (!w) { w = l; continue; }
        if (l->scans_seen != w->scans_seen) {
            if (l->scans_seen < w->scans_seen) w = l;
        } else if (lm_prox(l) != lm_prox(w)) {
            if (lm_prox(l) < lm_prox(w)) w = l;
        } else if (l->hits < w->hits) {
            w = l;
        }
    }
    return w;
}

static void place_prune(place_t *p)
{
    int o = 0;
    for (int i = 0; i < p->lm_count; i++) {
        landmark_t *l = &p->lm[i];
        bool keep = (l->flags & (ENV_LM_PINNED | ENV_LM_CONFIRMED)) ||
                    ((uint32_t)l->scans_seen * 100 >= p->scans * LM_PRUNE_PCT);
        if (keep) { if (o != i) p->lm[o] = *l; o++; }
    }
    p->lm_count = (uint8_t)o;
}

static void place_prune_enroll(place_t *p, int want)
{
    int need = (want + 1) / 2; if (need < 1) need = 1;
    int o = 0;
    for (int i = 0; i < p->lm_count; i++) {
        landmark_t *l = &p->lm[i];
        if ((l->flags & ENV_LM_PINNED) || l->scans_seen >= need) {
            if (o != i) p->lm[o] = *l;
            o++;
        }
    }
    p->lm_count = (uint8_t)o;
}

static void place_absorb(place_t *pl, const win_unit_t *win, int win_n)
{
    for (int w = 0; w < win_n; w++) {
        landmark_t *lm = lm_find(pl, win[w].unit);
        if (!lm) {

            if (win[w].rssi < ENV_LM_RSSI_FLOOR) continue;

            lm = (pl->lm_count < ENV_LM_MAX) ? &pl->lm[pl->lm_count++] : lm_weakest(pl);
            if (!lm) continue;
            if (lm->unit != win[w].unit) { memset(lm, 0, sizeof(*lm)); lm->unit = win[w].unit; }
        }
        if (lm->hits < 0xFFFF) lm->hits = (uint16_t)(lm->hits + win[w].cnt);
        if (lm->scans_seen < 0xFF) lm->scans_seen++;

        if (win[w].rssi != 0) {
            lm->rssi_typ = lm->rssi_typ
                ? (int8_t)((lm->rssi_typ * 3 + win[w].rssi) / 4)
                : win[w].rssi;
        }
        if (lm->name[0] == '\0' && win[w].name[0]) {
            snprintf(lm->name, ENV_LM_NAME, "%s", win[w].name);
        }
        if (lm->scans_seen >= LM_CONFIRM_SCANS) lm->flags |= ENV_LM_CONFIRMED;
    }
}

static int place_root(int i)
{
    for (int guard = 0; guard < ENV_MAX && i >= 0 && i < P.count; guard++) {
        int p = P.places[i].parent;
        if (p < 0 || p >= P.count || p == i) return i;
        i = p;
    }
    return i;
}

static int place_root_count(void)
{
    int n = 0;
    for (int i = 0; i < P.count; i++) if (place_root(i) == i) n++;
    return n;
}

static int place_overlap_pct(const place_t *a, const place_t *b)
{
    if (!a->lm_count || !b->lm_count) return 0;
    int inter = 0;
    for (int i = 0; i < a->lm_count; i++)
        for (int j = 0; j < b->lm_count; j++)
            if (a->lm[i].unit == b->lm[j].unit) { inter++; break; }
    int uni = a->lm_count + b->lm_count - inter;
    return uni > 0 ? inter * 100 / uni : 0;
}

static void place_attach(int child, int other)
{
    int root = place_root(other);
    if (root == child || root < 0 || root >= P.count) return;
    if (P.places[child].parent >= 0) return;

    int ov = place_overlap_pct(&P.places[child], &P.places[root]);
    if (ov < ENV_DUP_MIN_PCT) return;

    P.places[child].parent = (int8_t)root;
    ESP_LOGI(TAG, "env: %d filed under %d (one scan matched both, %d%% "
                  "landmark overlap)", child, root, ov);
}

static int place_new_slot(void)
{
    int idx;
    if (P.count < ENV_MAX) {
        idx = P.count++;
    } else {
        idx = 0;
        uint32_t oldest = P.places[0].last_seq;
        for (int i = 1; i < P.count; i++)
            if (P.places[i].last_seq < oldest) { oldest = P.places[i].last_seq; idx = i; }
    }
    memset(&P.places[idx], 0, sizeof(place_t));
    P.places[idx].born_boot = P.born_boot;
    P.places[idx].parent    = -1;

    for (int i = 0; i < P.count; i++)
        if (i != idx && P.places[i].parent == idx) P.places[i].parent = -1;
    return idx;
}

static int place_best_match(const win_unit_t *win, int win_n, int *sim_out,
                            uint8_t *also_out)
{
    int best = -1, best_sim = -1, best_distinct = 0;
    if (also_out) *also_out = 0;
    for (int i = 0; i < P.count; i++) {
        place_t *p = &P.places[i];
        int inter = 0, distinct = 0, wsum_win = 0;
        for (int w = 0; w < win_n; w++) {
            landmark_t *lm = lm_find(p, win[w].unit);

            if (!lm && win[w].rssi != 0 && win[w].rssi < ENV_LM_RSSI_FLOOR)
                continue;

            int wt = unit_weight(win[w].unit);
            wsum_win += wt;
            if (lm) {
                inter += wt;

                if (unit_df(win[w].unit) <= 1) distinct++;
            }
        }
        int wsum_place_only = 0;
        for (int k = 0; k < p->lm_count; k++) {
            bool in_win = false;
            for (int w = 0; w < win_n; w++)
                if (win[w].unit == p->lm[k].unit) { in_win = true; break; }
            if (!in_win) wsum_place_only += unit_weight(p->lm[k].unit);
        }
        int uni = wsum_win + wsum_place_only;
        int sim = uni > 0 ? inter * 100 / uni : 0;

        if (also_out && sim >= ENV_MATCH_PCT && i < 8) *also_out |= (uint8_t)(1u << i);
        if (sim > best_sim) { best_sim = sim; best = i; best_distinct = distinct; }
    }

    if (sim_out) *sim_out = best_sim < 0 ? 0 : best_sim;
    bool matched = (best >= 0 && best_sim >= ENV_MATCH_PCT &&
                    best_distinct >= ENV_MIN_DISTINCT);
    return matched ? best : -1;
}

static void place_enroll(const win_unit_t *win, int win_n)
{
    if (win_n < ENV_MIN_UNITS) { P.sim = 0; P.is_new = false; return; }

    if (L.target < 0) {
        int idx;

        int found = (!L.fresh && P.cur < 0) ? place_best_match(win, win_n, NULL, NULL) : -1;
        if (!L.fresh && P.cur >= 0 && P.cur < P.count) {
            idx = P.cur; P.is_new = false;
        } else if (found >= 0) {
            idx = found; P.is_new = false;
        } else {
            idx = place_new_slot();
            P.is_new = true;
        }
        L.target = (int8_t)idx;

        if (L.label[0]) snprintf(P.places[idx].label, ENV_LABEL_MAX, "%s", L.label);
    }

    place_t *pl = &P.places[L.target];
    pl->scans++;
    pl->last_seq = ++P.seq;
    place_absorb(pl, win, win_n);
    L.done++;

    P.cur   = L.target;
    P.sim   = 100;
    P.known = (lm_confirmed(pl) >= ENV_MIN_DISTINCT);

    if (L.done >= L.want) {
        if (L.reposition) {
            place_prune_enroll(pl, L.want);
            pl->quality = 100;
        } else {
            pl->quality = 55;
        }
        P.known = (lm_confirmed(pl) >= ENV_MIN_DISTINCT);
        ESP_LOGI(TAG, "learn done: env[%d] \"%s\" %d fixtures (%s, q=%u)",
                 L.target, pl->label, lm_confirmed(pl),
                 L.reposition ? "repositioned" : "stationary", (unsigned)pl->quality);
        L.active = false; L.target = -1;
    }
    persist_save();
}

static void place_fold(const win_unit_t *win, int win_n)
{
    if (L.active) { place_enroll(win, win_n); return; }
    if (win_n < ENV_MIN_UNITS) { P.sim = 0; P.is_new = false; return; }

    int best_sim = 0;
    uint8_t also = 0;
    int best = place_best_match(win, win_n, &best_sim, &also);

    int idx;
    if (best >= 0) {
        idx = best; P.is_new = false;
    } else {
        idx = place_new_slot();
        P.is_new = true;
    }

    place_t *pl = &P.places[idx];
    pl->scans++;
    pl->last_seq = ++P.seq;
    place_absorb(pl, win, win_n);

    for (int i = 0; i < P.count && i < 8; i++) {
        if (i == idx || !(also & (1u << i))) continue;
        place_attach(idx, i);
    }

    idx = place_root(idx);
    pl  = &P.places[idx];

    if (pl->scans >= LM_PRUNE_AFTER) place_prune(pl);

    if (pl->quality < 90) {
        uint32_t q = pl->scans * 10; if (q > 90) q = 90;
        if ((uint8_t)q > pl->quality) pl->quality = (uint8_t)q;
    }

    P.cur   = (int8_t)idx;
    P.sim   = (uint8_t)(best_sim < 0 ? 0 : best_sim);
    P.known = (pl->scans >= ENV_KNOWN_MIN && lm_confirmed(pl) >= ENV_MIN_DISTINCT);

    persist_save();
}

static bool s_enabled;

bool env_learn_is_enabled(void) { return s_enabled; }

void env_learn_set_enabled(bool on)
{
    if (s_enabled == on) return;
    s_enabled = on;
    nvs_handle_t h;
    if (sc_nvs_open(ENV_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, ENV_NVS_ON, on ? 1 : 0);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGW(TAG, "environment recognition %s", on ? "ON" : "off");
}

static void enabled_load(void)
{
    s_enabled = false;
    nvs_handle_t h;
    if (sc_nvs_open(ENV_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    uint8_t v = 0;
    if (nvs_get_u8(h, ENV_NVS_ON, &v) == ESP_OK) s_enabled = (v != 0);
    nvs_close(h);
}

void env_learn_init(uint32_t boot_count)
{

    memset(&P, 0, sizeof(P));
    P.cur = -1;
    P.born_boot = boot_count;

    enabled_load();
    persist_load();
    ESP_LOGI(TAG, "environments: %u stored, recognition %s",
             (unsigned)P.count, s_enabled ? "ON" : "off");
}

void env_learn_scan_begin(void)
{
    s_win_n = 0;
    s_win_open = true;
}

void env_learn_scan_ap(const uint8_t bssid[6], const char *ssid, int8_t rssi)
{
    if (!s_win_open || !bssid) return;

    uint64_t u = infra_place_key(bssid);
    for (int k = 0; k < s_win_n; k++)
        if (s_win[k].unit == u) {
            if (s_win[k].cnt < 0xFFFF) s_win[k].cnt++;

            if (rssi > s_win[k].rssi) s_win[k].rssi = rssi;
            return;
        }
    if (s_win_n >= WIN_MAX) return;

    s_win[s_win_n].unit = u;
    s_win[s_win_n].cnt  = 1;
    s_win[s_win_n].rssi = rssi;
    if (ssid && ssid[0]) {
        label_copy(s_win[s_win_n].name, ENV_LM_NAME, ssid);
    } else {

        snprintf(s_win[s_win_n].name, ENV_LM_NAME, "%02x:%02x:%02x\xC2\xB7unit",
                 bssid[0], bssid[1], bssid[2]);
    }
    s_win_n++;
}

void env_learn_scan_end(void)
{
    if (!s_win_open) return;
    s_win_open = false;

    {
        static uint64_t units[WIN_MAX];
        int n = s_win_n > WIN_MAX ? WIN_MAX : s_win_n;
        for (int i = 0; i < n; i++) units[i] = s_win[i].unit;
        sc_motion_scan(units, (uint16_t)n, (uint32_t)(esp_timer_get_time() / 1000));
    }

    if (!s_enabled) {
        P.cur = -1; P.sim = 0; P.known = false; P.is_new = false;
        return;
    }

    if (!sc_motion_is_settled()) {
        P.cur = -1; P.sim = 0; P.known = false; P.is_new = false;
        ESP_LOGI(TAG, "fold skipped: %s (%u%% of the last scan is still here)",
                 sc_motion_label(sc_motion_state()),
                 (unsigned)sc_motion_retained_pct());
        return;
    }

    place_fold(s_win, s_win_n);

    ESP_LOGI(TAG, "fold: %d units -> env %d/%u sim=%u%% %s%s",
             s_win_n, (int)P.cur, (unsigned)P.count, (unsigned)P.sim,
             P.known ? "known" : "new-ish", P.is_new ? " *NEW*" : "");
}

void env_learn_status(env_status_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));

    out->cur        = (P.cur >= 0) ? (int8_t)place_root(P.cur) : -1;
    out->count      = (uint8_t)place_root_count();
    out->similarity = P.sim;
    out->known      = P.known;
    out->is_new     = P.is_new;
    if (out->cur >= 0 && out->cur < P.count) {
        const place_t *pl = &P.places[out->cur];
        out->scans   = pl->scans;
        out->quality = pl->quality;
        snprintf(out->label, sizeof(out->label), "%s", pl->label);
    }
}

int env_learn_list(env_entry_t *out, int max)
{
    if (!out || max <= 0) return 0;

    int n = 0, cur_root = (P.cur >= 0) ? place_root(P.cur) : -1;
    for (int i = 0; i < P.count && n < max; i++) {
        if (place_root(i) != i) continue;
        const place_t *pl = &P.places[i];

        uint32_t scans = pl->scans;
        uint8_t  kids  = 0;
        for (int k = 0; k < P.count; k++) {
            if (k == i || place_root(k) != i) continue;
            kids++;
            scans += P.places[k].scans;
        }

        out[n].idx       = (uint8_t)i;
        out[n].landmarks = (uint8_t)lm_confirmed(pl);
        out[n].quality   = pl->quality;
        out[n].scans     = scans;
        out[n].variants  = kids;
        out[n].known     = (pl->scans >= ENV_KNOWN_MIN &&
                            lm_confirmed(pl) >= ENV_MIN_DISTINCT);
        out[n].current   = (cur_root == i);
        snprintf(out[n].label, sizeof(out[n].label), "%s", pl->label);
        n++;
    }
    return n;
}

int env_learn_variants(int idx, env_entry_t *out, int max)
{
    if (idx < 0 || idx >= P.count || !out || max <= 0) return 0;
    int n = 0;
    for (int i = 0; i < P.count && n < max; i++) {
        if (i == idx || place_root(i) != idx) continue;
        const place_t *pl = &P.places[i];
        out[n].idx       = (uint8_t)i;
        out[n].landmarks = (uint8_t)lm_confirmed(pl);
        out[n].quality   = pl->quality;
        out[n].scans     = pl->scans;
        out[n].variants  = 0;
        out[n].known     = false;
        out[n].current   = (P.cur == (int8_t)i);
        snprintf(out[n].label, sizeof(out[n].label), "%s", pl->label);
        n++;
    }
    return n;
}

void env_learn_detach(int idx)
{
    if (idx < 0 || idx >= P.count) return;
    if (P.places[idx].parent < 0) return;
    ESP_LOGI(TAG, "environment %d detached from %d", idx, P.places[idx].parent);
    P.places[idx].parent = -1;
    persist_save();
}

int env_learn_detail(int idx, env_landmark_t *out, int max)
{
    if (idx < 0 || idx >= P.count || !out || max <= 0) return 0;
    place_t *p = &P.places[idx];
    int n = p->lm_count < max ? p->lm_count : max;
    for (int i = 0; i < n; i++) {
        out[i].unit       = p->lm[i].unit;
        out[i].hits       = p->lm[i].hits;
        out[i].scans_seen = p->lm[i].scans_seen;
        out[i].flags      = p->lm[i].flags;
        snprintf(out[i].name, sizeof(out[i].name), "%s", p->lm[i].name);
    }
    return n;
}

void env_learn_label(int idx, const char *label)
{
    if (idx < 0) idx = P.cur;
    if (idx < 0 || idx >= P.count || !label) return;
    label_copy(P.places[idx].label, ENV_LABEL_MAX, label);
    persist_save();
    ESP_LOGI(TAG, "env[%d] named \"%s\"", idx, P.places[idx].label);
}

void env_learn_forget(int idx)
{
    if (idx < 0 || idx >= P.count) return;

    for (int k = 0; k < P.count; k++) {
        if (P.places[k].parent == idx)      P.places[k].parent = -1;
        else if (P.places[k].parent > idx)  P.places[k].parent--;
    }
    for (int k = idx + 1; k < P.count; k++) P.places[k - 1] = P.places[k];
    P.count--;
    memset(&P.places[P.count], 0, sizeof(place_t));
    if (P.cur == idx) P.cur = -1;
    else if (P.cur > idx) P.cur--;

    if (L.active) {
        if (L.target == idx) { L.active = false; L.target = -1; }
        else if (L.target > idx) L.target--;
    }
    persist_save();
    ESP_LOGW(TAG, "environment %d forgotten (%u left)", idx, (unsigned)P.count);
}

void env_learn_landmark_pin(int idx, uint64_t unit, bool pin)
{
    if (idx < 0 || idx >= P.count) return;
    landmark_t *l = lm_find(&P.places[idx], unit);
    if (!l) return;
    if (pin) l->flags |= ENV_LM_PINNED;
    else     l->flags &= (uint8_t)~ENV_LM_PINNED;
    persist_save();
}

bool env_learn_landmark_add(int idx, const uint8_t bssid[6], const char *ssid,
                            int8_t rssi)
{
    if (idx < 0 || idx >= P.count || !bssid) return false;
    place_t *p = &P.places[idx];
    uint64_t u = infra_place_key(bssid);

    landmark_t *l = lm_find(p, u);
    if (!l) {

        l = (p->lm_count < ENV_LM_MAX) ? &p->lm[p->lm_count++] : lm_weakest(p);
        if (!l) return false;
        memset(l, 0, sizeof(*l));
        l->unit = u;
        if (ssid && ssid[0]) label_copy(l->name, ENV_LM_NAME, ssid);
        else snprintf(l->name, ENV_LM_NAME, "%02x:%02x:%02x\xC2\xB7unit",
                      bssid[0], bssid[1], bssid[2]);
        if (rssi) l->rssi_typ = rssi;
    }

    l->flags |= (uint8_t)(ENV_LM_PINNED | ENV_LM_CONFIRMED);
    if (l->scans_seen < LM_CONFIRM_SCANS) l->scans_seen = LM_CONFIRM_SCANS;

    persist_save();
    ESP_LOGW(TAG, "landmark added by hand to env %d: %s", idx, l->name);
    return true;
}

void env_learn_landmark_rename(int idx, uint64_t unit, const char *name)
{
    if (idx < 0 || idx >= P.count) return;
    landmark_t *l = lm_find(&P.places[idx], unit);
    if (!l) return;
    if (name && name[0]) label_copy(l->name, ENV_LM_NAME, name);
    else                 l->name[0] = '\0';
    persist_save();
}

void env_learn_landmark_delete(int idx, uint64_t unit)
{
    if (idx < 0 || idx >= P.count) return;
    place_t *p = &P.places[idx];
    for (int i = 0; i < p->lm_count; i++) {
        if (p->lm[i].unit != unit) continue;
        for (int k = i + 1; k < p->lm_count; k++) p->lm[k - 1] = p->lm[k];
        p->lm_count--;
        persist_save();
        return;
    }
}

bool env_learn_is_fixture(uint64_t unit)
{
    if (P.cur < 0 || P.cur >= (int)P.count) return false;
    const landmark_t *lm = lm_find(&P.places[P.cur], unit);
    return lm && (lm->flags & (ENV_LM_CONFIRMED | ENV_LM_PINNED)) != 0;
}

void env_learn_reset(void)
{
    memset(&P.places, 0, sizeof(P.places));
    P.count = 0; P.cur = -1; P.sim = 0; P.known = false; P.is_new = false;
    L.active = false; L.target = -1;
    persist_save();
    ESP_LOGW(TAG, "all environments forgotten");
}

void env_learn_start(int want_scans, bool reposition, bool fresh,
                     const char *label)
{
    if (want_scans < 1)  want_scans = 1;
    if (want_scans > 20) want_scans = 20;
    L.active     = true;
    L.target     = -1;
    L.want       = (uint8_t)want_scans;
    L.done       = 0;
    L.reposition = reposition;
    L.fresh      = fresh;
    if (label && label[0]) label_copy(L.label, sizeof(L.label), label);
    else                   L.label[0] = '\0';
    ESP_LOGI(TAG, "learn start: %d scans, %s, %s environment%s%s", want_scans,
             reposition ? "repositioning" : "stationary",
             fresh ? "new" : "current",
             L.label[0] ? " named " : "", L.label);
}

void env_learn_cancel(void)
{
    if (!L.active) return;
    L.active = false; L.target = -1;
    ESP_LOGW(TAG, "learn cancelled");
    persist_save();
}

void env_learn_run_status(env_run_t *out)
{
    if (!out) return;
    out->active     = L.active;
    out->want       = L.want;
    out->done       = L.done;
    out->reposition = L.reposition;
    out->target     = L.target;
}
