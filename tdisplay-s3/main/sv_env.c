#include "sv_env.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "nvs.h"

#include "eui_db.h"
#include "infra_cluster.h"
#include "tds3_eui.h"

static const char *TAG = "sv_env";

#define NVS_NS        "sv_env"
#define PLACE_MAGIC   0x5E01u
#define WIN_MAX       48
#define CAND_SCANS    3
#define MATCH_ANCHOR  25
#define MATCH_PLAIN   50
#define SAVE_EVERY    25
#define GPS_VETO_M    400
#define GPS_NEAR_M    80

typedef struct __attribute__((packed)) {
    uint64_t unit;
    char     ssid[SV_ENV_SSID];
    uint16_t hits;
    uint16_t since;
    int8_t   rssi;
    uint8_t  flags;
} lm_t;

typedef struct __attribute__((packed)) {
    uint16_t magic;
    uint8_t  lm_n;
    uint8_t  quality;
    uint32_t id;
    char     name[SV_ENV_NAME];
    uint32_t scans;
    uint32_t last_seq;
    int32_t  lat_e7, lon_e7;
    uint8_t  has_gps;
    uint8_t  _pad[3];
    lm_t     lm[SV_ENV_LM];
} place_t;

typedef struct {
    uint64_t unit;
    char     ssid[SV_ENV_SSID];
    int8_t   rssi;
    uint8_t  cnt;
} wu_t;

static place_t s_pl[SV_ENV_MAX];
static bool    s_used[SV_ENV_MAX];
static bool    s_dirty[SV_ENV_MAX];
static uint32_t s_seq;

static int8_t  s_cur = -1;
static uint8_t s_score;
static uint8_t s_eligible;

static wu_t s_win[WIN_MAX];
static int  s_win_n;
static bool s_win_open;

static wu_t s_cand[WIN_MAX];
static int  s_cand_n;
static int  s_cand_scans;

static struct {
    bool    active, reposition, fresh;
    uint8_t want, done;
    int8_t  target;
    char    name[SV_ENV_NAME];
} L = { .target = -1 };

static bool s_moving;

static struct {
    bool    valid;
    int32_t lat, lon;
} s_gps;

static void key_of(int i, char k[4])
{
    snprintf(k, 4, "p%d", i);
}

static void save(int i)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    char k[4];
    key_of(i, k);
    esp_err_t err = s_used[i] ? nvs_set_blob(h, k, &s_pl[i], sizeof(place_t))
                              : nvs_erase_key(h, k);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "seq", s_seq);
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "save place %d: %s", i, esp_err_to_name(err));
    }
    nvs_close(h);
    s_dirty[i] = false;
}

void sv_env_init(void)
{

    nvs_handle_t h;
    if (nvs_open("envlearn", NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_all(h);
        nvs_commit(h);
        nvs_close(h);
    }

    int n = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u32(h, "seq", &s_seq);
        for (int i = 0; i < SV_ENV_MAX; i++) {
            char k[4];
            key_of(i, k);
            size_t sz = sizeof(place_t);
            if (nvs_get_blob(h, k, &s_pl[i], &sz) == ESP_OK &&
                sz == sizeof(place_t) && s_pl[i].magic == PLACE_MAGIC &&
                s_pl[i].lm_n <= SV_ENV_LM) {
                s_pl[i].name[SV_ENV_NAME - 1] = 0;
                s_used[i] = true;
                n++;
            }
        }
        nvs_close(h);
    }
    ESP_LOGI(TAG, "environments: %d stored", n);
}

static const char *const MOBILE_SSID[] = {
    "iphone", "ipad", "android", "galaxy", "pixel", "hotspot", "oneplus",
    "redmi", "xiaomi", "moto g", "moto e", "airpods", "mifi", "jetpack",
    "mobile wifi", "portable", "tesla", "mychevrolet", "mygmc", "mybuick",
    "fordpass", "uconnect", "toyota", "hondalink", "audi_", "bmw_", "vw_",
};

static bool icontains(const char *hay, const char *needle)
{
    const size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == needle[i]) {
            i++;
        }
        if (i == n) {
            return true;
        }
    }
    return false;
}

static bool eligible(const uint8_t b[6], const char *ssid)
{

    if (b[0] & 0x03) {
        return false;
    }
    if (tds3_eui_ready()) {
        uint16_t fl = 0;
        uint8_t cl = 0;
        eui_lookup(b, &fl, &cl);
        if (fl & EUI_FLAG_MOBILE_DEVICE) {
            return false;
        }
        switch (cl) {
        case EUI_CLASS_MOBILE:  case EUI_CLASS_PHONE:    case EUI_CLASS_TABLET:
        case EUI_CLASS_LAPTOP:  case EUI_CLASS_WEARABLE: case EUI_CLASS_AUDIO:
        case EUI_CLASS_VEHICLE: case EUI_CLASS_AUTOMOTIVE:
        case EUI_CLASS_TRACKER: case EUI_CLASS_DRONE:
        case EUI_CLASS_SMART_GLASSES:
            return false;
        default:
            break;
        }
    }
    if (ssid && ssid[0]) {
        if (strncasecmp(ssid, "DIRECT-", 7) == 0) {
            return false;
        }
        for (size_t i = 0; i < sizeof(MOBILE_SSID) / sizeof(MOBILE_SSID[0]); i++) {
            if (icontains(ssid, MOBILE_SSID[i])) {
                return false;
            }
        }
    }
    return true;
}

bool sv_env_landmark(const uint8_t bssid[6], const char *ssid, uint64_t *unit)
{
    if (!bssid || !eligible(bssid, ssid)) {
        return false;
    }
    if (unit) {
        *unit = infra_place_key(bssid);
    }
    return true;
}

void sv_env_scan_begin(void)
{
    s_win_n = 0;
    s_win_open = true;
}

void sv_env_scan_ap(const uint8_t bssid[6], const char *ssid, int8_t rssi)
{
    if (!s_win_open || !bssid || !eligible(bssid, ssid)) {
        return;
    }

    const uint64_t u = infra_place_key(bssid);
    for (int k = 0; k < s_win_n; k++) {
        if (s_win[k].unit == u) {
            if (rssi > s_win[k].rssi) {
                s_win[k].rssi = rssi;
            }
            if (!s_win[k].ssid[0] && ssid && ssid[0]) {
                snprintf(s_win[k].ssid, SV_ENV_SSID, "%s", ssid);
            }
            return;
        }
    }
    if (s_win_n >= WIN_MAX) {
        return;
    }
    wu_t *w = &s_win[s_win_n++];
    memset(w, 0, sizeof(*w));
    w->unit = u;
    w->rssi = rssi;
    if (ssid && ssid[0]) {

        size_t j = 0;
        for (size_t i = 0; ssid[i] && j + 1 < SV_ENV_SSID; i++) {
            const unsigned char c = (unsigned char)ssid[i];
            w->ssid[j++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
        w->ssid[j] = 0;
    } else {
        snprintf(w->ssid, SV_ENV_SSID, "hidden %02x%02x%02x", bssid[3], bssid[4],
                 bssid[5]);
    }
}

static int win_find(uint64_t unit)
{
    for (int k = 0; k < s_win_n; k++) {
        if (s_win[k].unit == unit) {
            return k;
        }
    }
    return -1;
}

static lm_t *lm_find(place_t *p, uint64_t unit)
{
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].unit == unit) {
            return &p->lm[k];
        }
    }
    return NULL;
}

static int presence(const place_t *p, const lm_t *l)
{
    const int span = (int)p->scans - (int)l->since;
    return span > 0 ? (l->hits * 100) / span : 100;
}

static int score_place(const place_t *p, bool *anchor_hit)
{
    int tot = 0, got = 0;
    *anchor_hit = false;
    for (int k = 0; k < p->lm_n; k++) {
        const lm_t *l = &p->lm[k];
        int w = presence(p, l) / 10 + 1;
        if (l->flags & (SV_LM_PINNED | SV_LM_ANCHOR)) {
            w += 5;
        }
        tot += w;
        if (win_find(l->unit) >= 0) {
            got += w;
            if (l->flags & SV_LM_ANCHOR) {
                *anchor_hit = true;
            }
        }
    }
    return tot ? got * 100 / tot : 0;
}

static int gps_distance_m(int32_t a_lat, int32_t a_lon, int32_t b_lat, int32_t b_lon)
{
    const double k = 1e-7 * M_PI / 180.0;
    const double x = (b_lon - a_lon) * k * cos((a_lat + b_lat) * 0.5 * k);
    const double y = (b_lat - a_lat) * k;
    return (int)(sqrt(x * x + y * y) * 6371000.0);
}

static int best_match(int *score_out)
{
    int best = -1, best_sc = 0;
    for (int i = 0; i < SV_ENV_MAX; i++) {
        if (!s_used[i]) {
            continue;
        }
        bool anchor = false;
        int sc = score_place(&s_pl[i], &anchor);
        bool ok = (anchor && sc >= MATCH_ANCHOR) || sc >= MATCH_PLAIN;

        if (s_gps.valid && s_pl[i].has_gps) {
            const int d = gps_distance_m(s_gps.lat, s_gps.lon, s_pl[i].lat_e7,
                                         s_pl[i].lon_e7);
            if (d > GPS_VETO_M) {
                ok = false;
            } else if (d < GPS_NEAR_M && sc > 0) {
                ok = true;
            }
        }
        if (ok && sc > best_sc) {
            best = i;
            best_sc = sc;
        }
    }
    *score_out = best_sc;
    return best;
}

static bool pick_anchor(place_t *p)
{
    int best = -1, best_v = -1000;
    for (int k = 0; k < p->lm_n; k++) {
        const lm_t *l = &p->lm[k];
        const int pr = presence(p, l);
        if (p->scans >= 3 && pr < 50) {
            continue;
        }
        const int v = pr / 2 + (l->rssi + 100);
        if (v > best_v) {
            best_v = v;
            best = k;
        }
    }
    int old = -1;
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].flags & SV_LM_ANCHOR) {
            old = k;
        }
        p->lm[k].flags &= (uint8_t)~SV_LM_ANCHOR;
    }
    if (best >= 0) {
        p->lm[best].flags |= SV_LM_ANCHOR;
    }
    return best != old;
}

static void add_lm(place_t *p, const wu_t *w)
{
    lm_t *slot = NULL;
    if (p->lm_n < SV_ENV_LM) {
        slot = &p->lm[p->lm_n++];
    } else {

        int weak = -1, weak_p = 1000;
        for (int k = 0; k < p->lm_n; k++) {
            if (p->lm[k].flags & (SV_LM_PINNED | SV_LM_ANCHOR)) {
                continue;
            }
            const int pr = presence(p, &p->lm[k]);
            if (pr < weak_p) {
                weak_p = pr;
                weak = k;
            }
        }
        if (weak < 0 || weak_p >= 30) {
            return;
        }
        slot = &p->lm[weak];
    }
    memset(slot, 0, sizeof(*slot));
    slot->unit = w->unit;
    snprintf(slot->ssid, SV_ENV_SSID, "%s", w->ssid);
    slot->hits = 1;
    slot->since = (uint16_t)(p->scans ? p->scans - 1 : 0);
    slot->rssi = w->rssi;
}

static void absorb(int i)
{
    place_t *p = &s_pl[i];
    p->scans++;
    p->last_seq = ++s_seq;
    const uint8_t before_n = p->lm_n;

    for (int w = 0; w < s_win_n; w++) {
        lm_t *l = lm_find(p, s_win[w].unit);
        if (l) {
            if (l->hits < UINT16_MAX) {
                l->hits++;
            }
            l->rssi = (int8_t)((l->rssi * 3 + s_win[w].rssi) / 4);
        } else {
            add_lm(p, &s_win[w]);
        }
    }
    for (int k = 0; k < p->lm_n; k++) {
        lm_t *l = &p->lm[k];
        const bool conf = (p->scans - l->since) >= 3 && presence(p, l) >= 50;
        l->flags = conf ? (l->flags | SV_LM_CONFIRMED)
                        : (l->flags & (uint8_t)~SV_LM_CONFIRMED);
    }
    if (p->quality < 90 && !L.active) {
        const uint32_t q = p->scans * 5;
        p->quality = (uint8_t)(q > 90 ? 90 : q);
    }
    if (s_gps.valid) {
        if (!p->has_gps) {
            p->has_gps = 1;
            s_dirty[i] = true;
        }

        p->lat_e7 += (s_gps.lat - p->lat_e7) / 8;
        p->lon_e7 += (s_gps.lon - p->lon_e7) / 8;
    }

    if (pick_anchor(p) || (p->scans <= 10 && p->lm_n != before_n) ||
        p->scans % SAVE_EVERY == 0) {
        s_dirty[i] = true;
    }
}

static uint32_t fnv1a(uint32_t h, const void *d, size_t n)
{
    const uint8_t *b = d;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h;
}

static int free_slot(void)
{
    for (int i = 0; i < SV_ENV_MAX; i++) {
        if (!s_used[i]) {
            return i;
        }
    }
    int v = -1;
    for (int i = 0; i < SV_ENV_MAX; i++) {
        if (s_pl[i].name[0] || i == s_cur) {
            continue;
        }
        if (v < 0 || s_pl[i].last_seq < s_pl[v].last_seq) {
            v = i;
        }
    }
    return v;
}

static int create(const wu_t *units, int n)
{
    const int i = free_slot();
    if (i < 0) {
        ESP_LOGW(TAG, "all %d places are named - not creating another", SV_ENV_MAX);
        return -1;
    }
    place_t *p = &s_pl[i];
    memset(p, 0, sizeof(*p));
    p->magic = PLACE_MAGIC;

    int strongest = 0;
    for (int k = 0; k < n && p->lm_n < SV_ENV_LM; k++) {
        lm_t *l = &p->lm[p->lm_n++];
        l->unit = units[k].unit;
        snprintf(l->ssid, SV_ENV_SSID, "%s", units[k].ssid);
        l->hits = units[k].cnt ? units[k].cnt : 1;
        l->rssi = units[k].rssi;
        if (units[k].rssi > units[strongest].rssi) {
            strongest = k;
        }
    }

    p->scans = 1;
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].hits > p->scans) {
            p->scans = p->lm[k].hits;
        }
    }

    uint32_t id;
    do {
        uint32_t seed = esp_random();
        id = fnv1a(2166136261u, &units[strongest].unit, sizeof(uint64_t));
        id = fnv1a(id, &s_seq, sizeof(s_seq));
        id = fnv1a(id, &seed, sizeof(seed));
        for (int j = 0; j < SV_ENV_MAX && id; j++) {
            if (s_used[j] && j != i && s_pl[j].id == id) {
                id = 0;
            }
        }
    } while (!id);
    p->id = id;

    if (s_gps.valid) {
        p->has_gps = 1;
        p->lat_e7 = s_gps.lat;
        p->lon_e7 = s_gps.lon;
    }
    s_used[i] = true;
    p->last_seq = ++s_seq;
    pick_anchor(p);
    s_dirty[i] = true;

    const lm_t *a = NULL;
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].flags & SV_LM_ANCHOR) {
            a = &p->lm[k];
        }
    }
    ESP_LOGI(TAG, "new place %08lX in slot %d: %u landmarks, anchor \"%s\"",
             (unsigned long)id, i, (unsigned)p->lm_n, a ? a->ssid : "-");
    return i;
}

static void cand_reset(void)
{
    s_cand_n = 0;
    s_cand_scans = 0;
}

static void cand_feed(void)
{
    int shared = 0;
    for (int w = 0; w < s_win_n; w++) {
        for (int c = 0; c < s_cand_n; c++) {
            if (s_cand[c].unit == s_win[w].unit) {
                shared++;
                break;
            }
        }
    }
    const int small = s_win_n < s_cand_n ? s_win_n : s_cand_n;
    if (s_cand_scans == 0 || !small || shared * 100 / small < 50) {
        memcpy(s_cand, s_win, sizeof(wu_t) * (size_t)s_win_n);
        s_cand_n = s_win_n;
        for (int c = 0; c < s_cand_n; c++) {
            s_cand[c].cnt = 1;
        }
        s_cand_scans = 1;
        return;
    }
    for (int w = 0; w < s_win_n; w++) {
        int c = 0;
        while (c < s_cand_n && s_cand[c].unit != s_win[w].unit) {
            c++;
        }
        if (c < s_cand_n) {
            s_cand[c].cnt++;
            if (s_win[w].rssi > s_cand[c].rssi) {
                s_cand[c].rssi = s_win[w].rssi;
            }
        } else if (s_cand_n < WIN_MAX) {
            s_cand[s_cand_n] = s_win[w];
            s_cand[s_cand_n].cnt = 1;
            s_cand_n++;
        }
    }
    s_cand_scans++;
}

static int cand_commit(void)
{
    static wu_t keep[WIN_MAX];
    int n = 0;
    for (int c = 0; c < s_cand_n; c++) {
        if (s_cand[c].cnt >= 2) {
            keep[n++] = s_cand[c];
        }
    }
    if (n < 2) {
        memcpy(keep, s_cand, sizeof(wu_t) * (size_t)s_cand_n);
        n = s_cand_n;
    }
    for (int a = 0; a < n; a++) {
        for (int b = a + 1; b < n; b++) {
            if (keep[b].rssi > keep[a].rssi) {
                const wu_t t = keep[a];
                keep[a] = keep[b];
                keep[b] = t;
            }
        }
    }
    cand_reset();
    return create(keep, n);
}

static void flush_dirty(void)
{
    for (int i = 0; i < SV_ENV_MAX; i++) {
        if (s_dirty[i]) {
            save(i);
        }
    }
}

void sv_env_scan_end(void)
{
    if (!s_win_open) {
        return;
    }
    s_win_open = false;
    s_eligible = (uint8_t)s_win_n;

    if (s_moving && !L.active) {
        s_cur = -1;
        s_score = 0;
        cand_reset();
        ESP_LOGI(TAG, "fold: moving - %d landmark APs heard, not matched or learned",
                 s_win_n);
        return;
    }

    if (s_win_n < 2) {

        s_score = 0;
        return;
    }

    int sc = 0;
    const int m = best_match(&sc);

    if (L.active) {
        if (L.target < 0 || !s_used[L.target]) {
            int t = -1;
            if (!L.fresh) {
                t = m >= 0 ? m : s_cur;
            }
            if (t < 0 || !s_used[t]) {
                t = create(s_win, s_win_n);
            }
            L.target = (int8_t)t;
            if (t >= 0 && L.name[0]) {
                snprintf(s_pl[t].name, SV_ENV_NAME, "%s", L.name);
                s_dirty[t] = true;
            }
        }
        if (L.target >= 0) {
            absorb(L.target);
            s_cur = L.target;
            s_score = 100;
            L.done++;
            if (L.done >= L.want) {
                s_pl[L.target].quality = L.reposition ? 100 : 60;
                s_dirty[L.target] = true;
                ESP_LOGI(TAG, "learn done: %08lX", (unsigned long)s_pl[L.target].id);
                L.active = false;
                L.target = -1;
            }
        } else {
            L.active = false;
        }
        cand_reset();
        flush_dirty();
        return;
    }

    if (m >= 0) {
        absorb(m);
        s_cur = (int8_t)m;
        s_score = (uint8_t)sc;
        cand_reset();
    } else {
        s_cur = -1;
        s_score = (uint8_t)sc;
        cand_feed();
        if (s_cand_scans >= CAND_SCANS) {
            const int n = cand_commit();
            if (n >= 0) {
                s_cur = (int8_t)n;
                s_score = 100;
            }
        }
    }
    flush_dirty();

    ESP_LOGI(TAG, "fold: %d landmark APs -> %s%08lX score %u%% (pending %d/%d)",
             s_win_n, s_cur >= 0 ? "" : "none ",
             s_cur >= 0 ? (unsigned long)s_pl[s_cur].id : 0UL, (unsigned)s_score,
             s_cand_scans, CAND_SCANS);
}

void sv_env_set_moving(bool moving)
{
    if (moving != s_moving) {
        s_moving = moving;
        if (moving) {
            s_cur = -1;
            cand_reset();
        }
    }
}

void sv_env_set_gps(int32_t lat_e7, int32_t lon_e7, bool valid)
{
    s_gps.valid = valid;
    s_gps.lat = lat_e7;
    s_gps.lon = lon_e7;
}

void sv_env_status(sv_env_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->cur = s_cur;
    out->score = s_score;
    out->pending = (uint8_t)s_cand_scans;
    out->eligible = s_eligible;
    for (int i = 0; i < SV_ENV_MAX; i++) {
        out->count += s_used[i];
    }
}

static int confirmed(const place_t *p)
{
    int n = 0;
    for (int k = 0; k < p->lm_n; k++) {
        n += (p->lm[k].flags & SV_LM_CONFIRMED) ? 1 : 0;
    }
    return n;
}

bool sv_env_get(int i, sv_env_entry_t *e)
{
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i] || !e) {
        return false;
    }
    const place_t *p = &s_pl[i];
    memset(e, 0, sizeof(*e));
    e->idx = (uint8_t)i;
    snprintf(e->id, sizeof(e->id), "%08lX", (unsigned long)p->id);
    snprintf(e->name, sizeof(e->name), "%s", p->name);
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].flags & SV_LM_ANCHOR) {
            snprintf(e->anchor, sizeof(e->anchor), "%s", p->lm[k].ssid);
        }
    }
    e->scans = p->scans;
    e->landmarks = (uint8_t)confirmed(p);
    e->quality = p->quality;
    e->known = p->scans >= 5 && e->landmarks >= 2;
    e->current = i == s_cur;
    e->has_gps = p->has_gps;
    e->lat_e7 = p->lat_e7;
    e->lon_e7 = p->lon_e7;
    return true;
}

int sv_env_list(sv_env_entry_t *out, int max)
{
    int n = 0;
    for (int i = 0; i < SV_ENV_MAX && n < max; i++) {
        if (sv_env_get(i, &out[n])) {
            n++;
        }
    }
    return n;
}

int sv_env_marks(int i, sv_env_mark_t *out, int max)
{
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i]) {
        return 0;
    }
    const place_t *p = &s_pl[i];
    int n = 0;

    for (int pass = 0; pass < 2; pass++) {
        for (int k = 0; k < p->lm_n && n < max; k++) {
            const bool a = (p->lm[k].flags & SV_LM_ANCHOR) != 0;
            if (a != (pass == 0)) {
                continue;
            }
            out[n].unit = p->lm[k].unit;
            snprintf(out[n].ssid, SV_ENV_SSID, "%s", p->lm[k].ssid);
            out[n].hits = p->lm[k].hits;
            out[n].rssi = p->lm[k].rssi;
            out[n].flags = p->lm[k].flags;
            n++;
        }
    }
    return n;
}

void sv_env_name(int i, const char *name)
{
    if (i < 0) {
        i = s_cur;
    }
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i] || !name) {
        return;
    }
    size_t j = 0;
    for (size_t k = 0; name[k] && j + 1 < SV_ENV_NAME; k++) {
        const unsigned char c = (unsigned char)name[k];
        s_pl[i].name[j++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    }
    s_pl[i].name[j] = 0;
    save(i);
    ESP_LOGI(TAG, "place %08lX named \"%s\"", (unsigned long)s_pl[i].id,
             s_pl[i].name);
}

void sv_env_forget(int i)
{
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i]) {
        return;
    }
    s_used[i] = false;
    if (s_cur == i) {
        s_cur = -1;
    }
    save(i);
}

void sv_env_pin(int i, uint64_t unit, bool pin)
{
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i]) {
        return;
    }
    lm_t *l = lm_find(&s_pl[i], unit);
    if (l) {
        l->flags = pin ? (l->flags | SV_LM_PINNED) : (l->flags & (uint8_t)~SV_LM_PINNED);
        save(i);
    }
}

void sv_env_drop(int i, uint64_t unit)
{
    if (i < 0 || i >= SV_ENV_MAX || !s_used[i]) {
        return;
    }
    place_t *p = &s_pl[i];
    for (int k = 0; k < p->lm_n; k++) {
        if (p->lm[k].unit == unit) {
            memmove(&p->lm[k], &p->lm[k + 1], sizeof(lm_t) * (size_t)(p->lm_n - k - 1));
            p->lm_n--;
            pick_anchor(p);
            save(i);
            return;
        }
    }
}

void sv_env_learn(int scans, bool reposition, bool fresh, const char *name)
{
    L.active = true;
    L.want = (uint8_t)(scans > 0 ? scans : 5);
    L.done = 0;
    L.reposition = reposition;
    L.fresh = fresh;
    L.target = -1;
    snprintf(L.name, sizeof(L.name), "%s", name ? name : "");
}

void sv_env_cancel(void)
{
    L.active = false;
    L.target = -1;
}

void sv_env_run(sv_env_run_t *out)
{
    if (!out) {
        return;
    }
    out->active = L.active;
    out->want = L.want;
    out->done = L.done;
    out->target = L.target;
}
