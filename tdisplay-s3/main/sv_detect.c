#include "sv_detect.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "sv_motion.h"

static const char *TAG = "sv_detect";

static sv_hit_t *s_hits;
static int s_n;
static bool s_full;
static SemaphoreHandle_t s_lock;

static sv_alert_fn s_alert;
static uint8_t s_alert_min = 60;
static sv_rotate_fn s_rotate;
static uint32_t s_rotations, s_unlinked, s_returns, s_on_clock, s_rejoins;

static uint8_t s_ctx = SV_CTX_PLACE;
static char    s_place_id[9];

static int s_place = -1;
static uint32_t s_place_since_s;
static uint32_t s_place_lost_s;

static bool s_focus_on;
static uint8_t s_focus_mac[6];
static uint8_t s_focus_src;
static int8_t s_ring[SV_LOCATE_HIST];
static int s_ring_n, s_ring_head;
static int64_t s_ring_last_us;
static int8_t s_ring_best;
static int32_t s_fast_x10, s_slow_x10;

#define LOCK()   xSemaphoreTake(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_lock)

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static bool clk_locked(const sv_rotclk_t *c)
{
    return c->period_ms && c->on_time;
}

#define NVS_NS      "svhits"
#define SAVED_MAGIC 0x5648u
#define SAVED_VER   3
#define SAVE_BATCH  4

typedef struct {
    uint16_t magic;
    uint8_t  ver;
    uint8_t  src;
    uint8_t  mac[6];
    uint8_t  cat, conf;
    int8_t   rssi_best;
    uint8_t  random_addr, has_pos, pad;
    uint16_t rotations;
    uint16_t count;
    uint32_t seq;
    uint32_t boot;
    uint32_t shape;
    int32_t  lat_e7, lon_e7;
    uint32_t first_utc, last_utc;
    uint8_t  ctx_first, ctx_mask;
    char     env_id[9];
    uint16_t appearance;
    char     label[28];
    char     why[48];
    char     name[33];
    char     vendor[24];
} saved_t;

_Static_assert(sizeof(saved_t) < 256, "saved_t grew; the NVS budget assumes ~170 B");

static bool     s_slot_used[SV_SAVED_MAX];
static uint32_t s_slot_seq[SV_SAVED_MAX];
static uint32_t s_seq;
static uint32_t s_boot;
static uint32_t s_last_save_s;
static bool     s_saved_once;
static uint32_t s_erase_slots;

static void slot_key(int i, char k[6])
{
    snprintf(k, 6, "h%d", i);
}

static bool saveable(const sv_hit_t *h)
{
    return !h->settling && sv_conf_bucket(h->conf) == SV_CONF_CONFIRMED;
}

static void want_save(sv_hit_t *h)
{
    if (saveable(h)) {
        h->save_dirty = true;
    }
}

static void restore(void)
{
    nvs_handle_t nh;
    if (nvs_open(NVS_NS, NVS_READWRITE, &nh) != ESP_OK) {
        ESP_LOGW(TAG, "no NVS - confirmed detections will not survive a reboot");
        return;
    }

    nvs_get_u32(nh, "boot", &s_boot);
    s_boot++;
    if (nvs_set_u32(nh, "boot", s_boot) == ESP_OK) {
        nvs_commit(nh);
    }

    int n = 0;
    for (int i = 0; i < SV_SAVED_MAX && s_n < SV_HITS_MAX; i++) {
        static saved_t r;
        char k[6];
        slot_key(i, k);
        size_t sz = sizeof(r);
        if (nvs_get_blob(nh, k, &r, &sz) != ESP_OK || sz != sizeof(r) ||
            r.magic != SAVED_MAGIC || r.ver != SAVED_VER) {
            continue;
        }
        s_slot_used[i] = true;
        s_slot_seq[i] = r.seq;
        if (r.seq > s_seq) {
            s_seq = r.seq;
        }
        sv_hit_t *h = &s_hits[s_n++];
        memset(h, 0, sizeof(*h));
        memcpy(h->mac, r.mac, 6);
        h->src = r.src;
        h->cat = r.cat < SV_CAT_COUNT ? r.cat : 0;
        h->conf = r.conf;
        h->rssi_best = r.rssi_best;

        h->rssi_last = -127;
        h->count = r.count;
        h->random_addr = r.random_addr;
        h->rotations = r.rotations;
        h->shape = r.shape;
        h->peak_conc = 1;
        h->has_pos = r.has_pos;
        h->lat_e7 = r.lat_e7;
        h->lon_e7 = r.lon_e7;
        h->first_utc = r.first_utc;
        h->last_utc = r.last_utc;
        h->ctx_first = r.ctx_first;
        h->ctx_mask = r.ctx_mask;
        h->appearance = r.appearance;
        memcpy(h->env_id, r.env_id, sizeof(h->env_id));
        h->env_id[sizeof(h->env_id) - 1] = 0;
        #define COPY(f) do { memcpy(h->f, r.f, sizeof(h->f)); h->f[sizeof(h->f) - 1] = 0; } while (0)
        COPY(label);
        COPY(why);
        COPY(name);
        COPY(vendor);
        #undef COPY
        h->prior = true;
        h->earlier = true;
        h->saved = (int8_t)i;
        h->saved_rssi = r.rssi_best;
        h->saved_count = r.count;
        n++;
    }
    nvs_close(nh);

    nvs_stats_t st;
    if (nvs_get_stats(NULL, &st) == ESP_OK) {
        ESP_LOGI(TAG, "restored %d confirmed detection(s), boot %lu; NVS %u/%u entries used",
                 n, (unsigned long)s_boot, (unsigned)st.used_entries,
                 (unsigned)st.total_entries);
    } else {
        ESP_LOGI(TAG, "restored %d confirmed detection(s), boot %lu", n,
                 (unsigned long)s_boot);
    }
}

static int take_slot(void)
{
    int v = -1;
    for (int i = 0; i < SV_SAVED_MAX; i++) {
        if (!s_slot_used[i]) {
            v = i;
            break;
        }
        if (v < 0 || s_slot_seq[i] < s_slot_seq[v]) {
            v = i;
        }
    }
    if (s_slot_used[v]) {
        for (int j = 0; j < s_n; j++) {
            if (s_hits[j].saved == v) {
                s_hits[j].saved = -1;
            }
        }
    }
    s_slot_used[v] = true;
    return v;
}

static void flush_saves(uint32_t now)
{
    static saved_t buf[SAVE_BATCH];
    static int8_t slot[SAVE_BATCH];
    if (s_saved_once && now - s_last_save_s < SV_SAVE_EVERY_S) {
        return;
    }
    int n = 0;
    LOCK();
    for (int i = 0; i < s_n && n < SAVE_BATCH; i++) {
        sv_hit_t *h = &s_hits[i];
        if (!h->save_dirty) {
            continue;
        }
        h->save_dirty = false;
        if (!saveable(h)) {
            continue;
        }
        if (h->saved < 0) {
            h->saved = (int8_t)take_slot();
        }
        saved_t *r = &buf[n];
        memset(r, 0, sizeof(*r));
        r->magic = SAVED_MAGIC;
        r->ver = SAVED_VER;
        r->src = h->src;
        memcpy(r->mac, h->mac, 6);
        r->cat = h->cat;
        r->conf = h->conf;
        r->rssi_best = h->rssi_best;
        r->random_addr = h->random_addr;
        r->has_pos = h->has_pos;
        r->rotations = h->rotations;
        r->count = h->count;
        r->seq = ++s_seq;
        r->boot = s_boot;
        r->shape = h->shape;
        r->lat_e7 = h->lat_e7;
        r->lon_e7 = h->lon_e7;
        r->first_utc = h->first_utc;
        r->last_utc = h->last_utc;
        r->ctx_first = h->ctx_first;
        r->ctx_mask = h->ctx_mask;
        r->appearance = h->appearance;
        memcpy(r->env_id, h->env_id, sizeof(r->env_id));
        memcpy(r->label, h->label, sizeof(r->label));
        memcpy(r->why, h->why, sizeof(r->why));
        memcpy(r->name, h->name, sizeof(r->name));
        memcpy(r->vendor, h->vendor, sizeof(r->vendor));
        s_slot_seq[h->saved] = r->seq;
        h->saved_rssi = h->rssi_best;
        h->saved_count = h->count;
        slot[n++] = h->saved;
    }
    const uint32_t erase = s_erase_slots;
    s_erase_slots = 0;
    UNLOCK();
    if (erase) {
        nvs_handle_t nh;
        if (nvs_open(NVS_NS, NVS_READWRITE, &nh) == ESP_OK) {
            for (int k = 0; k < SV_SAVED_MAX; k++) {
                char key[6];
                slot_key(k, key);
                if (erase & (1u << k)) {
                    nvs_erase_key(nh, key);
                }
            }
            nvs_commit(nh);
            nvs_close(nh);
        }
    }
    if (!n) {
        return;
    }
    s_saved_once = true;
    s_last_save_s = now;

    nvs_handle_t nh;
    if (nvs_open(NVS_NS, NVS_READWRITE, &nh) != ESP_OK) {
        return;
    }
    esp_err_t err = ESP_OK;
    for (int k = 0; k < n && err == ESP_OK; k++) {
        char key[6];
        slot_key(slot[k], key);
        err = nvs_set_blob(nh, key, &buf[k], sizeof(buf[k]));
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "saved %s %02X:%02X:%02X:%02X:%02X:%02X %u%% to slot %d",
                     sv_cat_short(buf[k].cat), buf[k].mac[0], buf[k].mac[1],
                     buf[k].mac[2], buf[k].mac[3], buf[k].mac[4], buf[k].mac[5],
                     (unsigned)buf[k].conf, (int)slot[k]);
        }
    }
    if (err == ESP_OK) {
        err = nvs_commit(nh);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "save detections: %s", esp_err_to_name(err));
    }
    nvs_close(nh);
}

static void erase_saved(void)
{
    nvs_handle_t nh;
    if (nvs_open(NVS_NS, NVS_READWRITE, &nh) != ESP_OK) {
        return;
    }
    esp_err_t err = nvs_erase_all(nh);
    if (err == ESP_OK) {
        err = nvs_set_u32(nh, "boot", s_boot);
    }
    if (err == ESP_OK) {
        err = nvs_commit(nh);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "erase saved detections: %s", esp_err_to_name(err));
    }
    nvs_close(nh);
}

esp_err_t sv_detect_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_hits = heap_caps_calloc(SV_HITS_MAX, sizeof(sv_hit_t),
                              MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_lock || !s_hits) {
        ESP_LOGE(TAG, "no memory for the detection table");
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "detection table: %d rows in PSRAM (%u KB)", SV_HITS_MAX,
             (unsigned)(SV_HITS_MAX * sizeof(sv_hit_t) / 1024));
    restore();
    return ESP_OK;
}

static int find(const uint8_t mac[6], uint8_t src)
{
    for (int i = 0; i < s_n; i++) {
        if (s_hits[i].src == src && memcmp(s_hits[i].mac, mac, 6) == 0) {
            return i;
        }
    }
    return -1;
}

static void sanitize(char *dst, size_t cap, const char *src)
{
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] && j + 1 < cap; i++) {
            const unsigned char c = (unsigned char)src[i];
            dst[j++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
    }
    dst[j] = '\0';
}

static void ring_push(int8_t rssi)
{
    s_ring[s_ring_head] = rssi;
    s_ring_head = (s_ring_head + 1) % SV_LOCATE_HIST;
    if (s_ring_n < SV_LOCATE_HIST) {
        s_ring_n++;
    }
    s_ring_last_us = esp_timer_get_time();
    if (rssi > s_ring_best) {
        s_ring_best = rssi;
    }

    const int32_t x10 = (int32_t)rssi * 10;
    if (s_ring_n == 1) {
        s_fast_x10 = s_slow_x10 = x10;
    } else {
        s_fast_x10 += (x10 - s_fast_x10) * 35 / 100;
        s_slow_x10 += (x10 - s_slow_x10) * 8 / 100;
    }
}

static struct {
    volatile bool valid;
    int32_t lat, lon;
} s_pos;

void sv_detect_set_position(int32_t lat_e7, int32_t lon_e7, bool valid)
{
    s_pos.lat = lat_e7;
    s_pos.lon = lon_e7;
    s_pos.valid = valid;
}

static uint32_t utc_now(void)
{
    const time_t t = time(NULL);
    return t >= 1704067200 ? (uint32_t)t : 0;
}

static void note_signal(sv_hit_t *h, int8_t rssi)
{
    const uint32_t now = now_s();
    const uint32_t utc = utc_now();
    if (utc) {
        if (!h->first_utc) {
            h->first_utc = utc;
        }
        h->last_utc = utc;
    }
    if (h->prior) {

        h->prior = false;
        h->first_s = h->addr_first_s = now;
        want_save(h);
    }
    const uint8_t bit = (uint8_t)(1u << s_ctx);
    if (!(h->ctx_mask & bit)) {

        if (h->ctx_mask) {
            want_save(h);
        }
        h->ctx_mask |= bit;
    }
    h->rssi_last = rssi;

    if (s_pos.valid && (!h->has_pos || rssi >= h->rssi_best)) {
        h->has_pos = true;
        h->lat_e7 = s_pos.lat;
        h->lon_e7 = s_pos.lon;
    }
    if (rssi > h->rssi_best) {
        h->rssi_best = rssi;
        if (h->saved >= 0 && h->rssi_best >= h->saved_rssi + SV_SAVE_DB) {
            h->save_dirty = true;
        }
    }
    h->last_s = now;
    if (h->count < UINT16_MAX) {
        h->count++;
        if (h->saved >= 0 && h->count >= 2u * h->saved_count) {
            h->save_dirty = true;
        }
    }
    if (s_focus_on && h->src == s_focus_src && memcmp(h->mac, s_focus_mac, 6) == 0) {
        ring_push(rssi);
    }
}

static uint32_t shape_of(const sv_obs_t *o, const sv_verdict_t *v)
{
    uint32_t h = 2166136261u;
    #define MIX(b) (h = (h ^ (uint8_t)(b)) * 16777619u)
    MIX(o->src);
    MIX(v->cat);
    MIX(o->company_id);
    MIX(o->company_id >> 8);
    MIX(o->tracker_kind);
    for (int i = 0; i < o->n_uuid16; i++) {
        MIX(o->uuid16[i]);
        MIX(o->uuid16[i] >> 8);
    }
    if (!o->tracker_kind) {
        for (const char *c = v->label; *c; c++) {
            MIX(*c);
        }
    }

    if (o->ibeacon) {
        for (int i = 0; i < 20; i++) {
            MIX(o->ibeacon_id[i]);
        }
    }
    if (o->src == SV_SRC_PROBE && o->name) {
        MIX(0xFF);
        for (const char *c = o->name; *c; c++) {
            MIX(*c);
        }
    }
    #undef MIX
    return h;
}

static int victim(void)
{
    int v = 0;
    for (int i = 1; i < s_n; i++) {
        const sv_hit_t *a = &s_hits[i], *b = &s_hits[v];
        const int ab = sv_conf_bucket(a->conf), bb = sv_conf_bucket(b->conf);
        if (ab < bb || (ab == bb && a->last_s < b->last_s)) {
            v = i;
        }
    }
    return v;
}

static int split_link(const uint8_t mac[6], uint8_t src)
{
    for (int k = 0; k < s_n; k++) {
        sv_hit_t *p = &s_hits[k];
        if (p->src != src || !p->rotations || memcmp(p->prev_mac, mac, 6) != 0) {
            continue;
        }
        s_rotations--;
        s_unlinked++;
        if (p->last_link == SV_LINK_RETURN && s_returns) {
            s_returns--;
        } else if (p->last_link == SV_LINK_CLOCK && s_on_clock) {
            s_on_clock--;
        } else if (p->last_link == SV_LINK_REJOIN && s_rejoins) {
            s_rejoins--;
        }
        p->last_link = SV_LINK_NONE;
        if (s_n < SV_HITS_MAX) {
            sv_hit_t *y = &s_hits[s_n++];
            p = &s_hits[k];
            *y = *p;
            y->first_s = y->addr_first_s;
            y->rotations = 0;
            y->last_link = SV_LINK_NONE;
            memset(&y->clk, 0, sizeof(y->clk));
            memset(&y->prev_clk, 0, sizeof(y->prev_clk));
            y->clk_new = false;
            memset(y->prev_mac, 0, 6);
            y->settling = true;
            y->unread = false;

            y->count = 0;
            y->saved = -1;
            y->save_dirty = false;
        }
        memcpy(p->mac, mac, 6);
        memset(p->prev_mac, 0, 6);
        p->addr_first_s = p->prev_first_s;
        p->rotations = p->prev_rotations;
        p->clk = p->prev_clk;
        p->clk_new = false;
        want_save(p);
        ESP_LOGW(TAG, "link undone: %02X:%02X:%02X:%02X:%02X:%02X is back, "
                      "so it did not rotate",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        return k;
    }
    return -1;
}

bool sv_detect_note(const sv_obs_t *o, const sv_verdict_t *v, int8_t rssi,
                    uint8_t channel)
{
    if (!s_hits || !o || !v || !o->mac) {
        return false;
    }
    bool created = false;
    sv_hit_t alert_copy;
    bool alert = false;

    LOCK();
    int i = find(o->mac, o->src);
    if (i < 0 && o->random_addr) {
        i = split_link(o->mac, o->src);
    }
    if (i < 0) {
        if (s_n < SV_HITS_MAX) {
            i = s_n++;
        } else {
            s_full = true;
            i = victim();
        }
        sv_hit_t *h = &s_hits[i];
        memset(h, 0, sizeof(*h));
        memcpy(h->mac, o->mac, 6);
        h->src = o->src;
        h->first_s = now_s();
        h->rssi_best = INT8_MIN;
        h->unread = true;
        h->random_addr = o->random_addr;
        h->shape = shape_of(o, v);
        h->settling = h->random_addr;
        h->addr_first_s = h->first_s;
        h->peak_conc = 1;
        h->saved = -1;
        h->ctx_first = s_ctx;
        if (s_ctx == SV_CTX_PLACE) {
            memcpy(h->env_id, s_place_id, sizeof(h->env_id));
        }
        created = true;
    }

    sv_hit_t *h = &s_hits[i];
    const uint8_t was_conf = h->conf;
    bool renamed = false;

    if (v->conf >= h->conf) {
        h->cat = v->cat;
        h->conf = v->conf;
        snprintf(h->label, sizeof(h->label), "%s", v->label);
        snprintf(h->why, sizeof(h->why), "%s", v->why);
    }
    if (channel) {
        h->channel = channel;
    }
    if (o->name && o->name[0]) {
        char nm[sizeof(h->name)];
        sanitize(nm, sizeof(nm), o->name);
        if (strcmp(nm, h->name) != 0) {
            memcpy(h->name, nm, sizeof(nm));
            renamed = true;
        }
    }
    if (o->appearance && o->appearance != h->appearance) {
        h->appearance = o->appearance;
        renamed = true;
    }
    const char *vend = o->vendor ? o->vendor : o->company;
    if (vend && vend[0] && !h->vendor[0]) {
        sanitize(h->vendor, sizeof(h->vendor), vend);
    }
    note_signal(h, rssi);
    if (h->saved < 0 || h->conf > was_conf || renamed) {
        want_save(h);
    }

    if (created && !h->settling && h->conf >= s_alert_min && s_alert) {
        alert_copy = *h;
        alert = true;
    }
    UNLOCK();

    if (created) {
        ESP_LOGW(TAG, "%s%s %02X:%02X:%02X:%02X:%02X:%02X %s %u%% %d dBm [%s] \"%s\" (%s%s%s)",
                 h->settling ? "new addr, " : "", sv_cat_short(h->cat), o->mac[0], o->mac[1], o->mac[2],
                 o->mac[3], o->mac[4], o->mac[5], sv_src_name(o->src),
                 (unsigned)h->conf, (int)rssi, h->why, h->label, sv_ctx_name(h->ctx_first),
                 h->env_id[0] ? " " : "", h->env_id);
    }
    if (alert) {
        s_alert(&alert_copy);
    }
    return created;
}

void sv_detect_rssi(const uint8_t mac[6], uint8_t src, int8_t rssi)
{
    if (!s_hits || !mac) {
        return;
    }
    LOCK();
    int i = find(mac, src);

    if (i < 0) {
        i = split_link(mac, src);
    }
    if (i >= 0) {
        note_signal(&s_hits[i], rssi);
    }
    UNLOCK();
}

bool sv_detect_known(const uint8_t mac[6], uint8_t src)
{
    if (!s_hits || !mac) {
        return false;
    }
    LOCK();
    const bool k = find(mac, src) >= 0;
    UNLOCK();
    return k;
}

static sv_sort_t s_sort_key;

static int cmp_hits(const void *pa, const void *pb)
{
    const sv_hit_t *a = pa, *b = pb;
    switch (s_sort_key) {
    case SV_SORT_CONF:
        if (a->conf != b->conf) {
            return (int)b->conf - (int)a->conf;
        }
        return (int)(b->last_s - a->last_s);
    case SV_SORT_SIGNAL:
        if (a->rssi_last != b->rssi_last) {
            return (int)b->rssi_last - (int)a->rssi_last;
        }
        return (int)b->conf - (int)a->conf;
    default:
        if (a->last_s != b->last_s) {
            return a->last_s < b->last_s ? 1 : -1;
        }
        return (int)b->conf - (int)a->conf;
    }
}

int sv_detect_copy(sv_hit_t *out, int max, uint8_t cat, uint8_t min_conf,
                   sv_scope_t scope, sv_sort_t sort)
{
    if (!s_hits || !out || max <= 0) {
        return 0;
    }
    const uint32_t now = now_s();
    int n = 0;
    LOCK();
    for (int i = 0; i < s_n && n < max; i++) {
        const sv_hit_t *h = &s_hits[i];

        if (h->settling) {
            continue;
        }
        if (cat != SV_CAT_NONE && h->cat != cat) {
            continue;
        }
        if (h->conf < min_conf) {
            continue;
        }
        if (scope != SV_SCOPE_LIFETIME && h->prior) {
            continue;
        }
        if (scope == SV_SCOPE_NOW && now - h->last_s > SV_ACTIVE_S) {
            continue;
        }
        out[n++] = *h;
    }
    UNLOCK();

    s_sort_key = sort;
    qsort(out, (size_t)n, sizeof(out[0]), cmp_hits);
    return n;
}

bool sv_detect_get(const uint8_t mac[6], uint8_t src, sv_hit_t *out)
{
    if (!s_hits || !mac || !out) {
        return false;
    }
    LOCK();
    const int i = find(mac, src);
    if (i >= 0) {
        *out = s_hits[i];
    }
    UNLOCK();
    return i >= 0;
}

void sv_detect_counts(sv_counts_t *out, uint8_t min_conf)
{
    sv_detect_counts_in(out, min_conf, SV_SCOPE_LIFETIME);
}

void sv_detect_counts_in(sv_counts_t *out, uint8_t min_conf, sv_scope_t scope)
{

    const bool session = scope == SV_SCOPE_SESSION;
#define OUT_OF_SCOPE(h) (session && (h)->prior)
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!s_hits) {
        return;
    }
    const uint32_t now = now_s();
    LOCK();
    for (int i = 0; i < s_n; i++) {
        const sv_hit_t *h = &s_hits[i];
        if (h->conf < min_conf || OUT_OF_SCOPE(h)) {
            continue;
        }
        if (h->settling) {
            out->settling++;
            continue;
        }
        out->total++;
        out->by_cat[h->cat < SV_CAT_COUNT ? h->cat : 0]++;
        switch (sv_conf_bucket(h->conf)) {
        case SV_CONF_CONFIRMED: out->confirmed++; break;
        case SV_CONF_LIKELY:    out->likely++;    break;
        default:                out->possible++;  break;
        }
        if (h->unread) {
            out->unread++;
        }
        if (h->prior) {
            out->prior++;
        } else if (now - h->last_s <= SV_ACTIVE_S) {
            out->active++;
            out->active_by_cat[h->cat < SV_CAT_COUNT ? h->cat : 0]++;
            if (h->conf > out->worst_conf) {
                out->worst_conf = h->conf;
            }
        }
    }

    for (int i = 0; i < s_n; i++) {
        const sv_hit_t *h = &s_hits[i];
        if (h->conf < min_conf || h->settling || OUT_OF_SCOPE(h)) {
            continue;
        }
        if (!h->random_addr) {
            out->at_least++;
            continue;
        }
        bool first = true;
        uint8_t peak = h->peak_conc ? h->peak_conc : 1;
        for (int j = 0; j < s_n; j++) {
            const sv_hit_t *o = &s_hits[j];
            if (o->conf < min_conf || o->settling || !o->random_addr ||
                OUT_OF_SCOPE(o) || o->src != h->src || o->shape != h->shape) {
                continue;
            }
            if (j < i) {
                first = false;
                break;
            }
            if (o->peak_conc > peak) {
                peak = o->peak_conc;
            }
        }
        if (first) {
            out->at_least += peak;
        }
    }
    if (out->at_least > out->total) {
        out->at_least = out->total;
    }
    out->full = s_full;
    out->rotations = s_rotations;
    out->unlinked = s_unlinked;
    out->returns = s_returns;
    out->on_clock = s_on_clock;
    out->rejoins = s_rejoins;
    for (int i = 0; i < s_n; i++) {
        if (!s_hits[i].settling && s_hits[i].conf >= min_conf &&
            !OUT_OF_SCOPE(&s_hits[i]) && clk_locked(&s_hits[i].clk)) {
            out->locked++;
        }
    }
    out->still_s = s_place_since_s ? now - s_place_since_s : 0;
    UNLOCK();
#undef OUT_OF_SCOPE
}

const char *sv_ctx_name(uint8_t ctx)
{
    switch (ctx) {
    case SV_CTX_PLACE: return "place";
    case SV_CTX_WALK:  return "walking";
    case SV_CTX_DRIVE: return "driving";
    default:           return "unknown";
    }
}

void sv_detect_set_motion(uint8_t motion)
{
    if (!s_lock) {
        return;
    }
    const uint8_t ctx = motion == SV_MOTION_WALKING ? SV_CTX_WALK
                      : motion == SV_MOTION_DRIVING ? SV_CTX_DRIVE
                                                    : SV_CTX_PLACE;
    LOCK();
    if (ctx != s_ctx) {
        s_ctx = ctx;
        if (ctx != SV_CTX_PLACE) {

            s_place = -1;
            s_place_since_s = 0;
            s_place_lost_s = 0;
            s_place_id[0] = 0;
        }
    }
    UNLOCK();
}

void sv_detect_set_place(int place, const char *id)
{
    if (!s_lock) {
        return;
    }
    const uint32_t now = now_s();
    LOCK();
    snprintf(s_place_id, sizeof(s_place_id), "%s", place >= 0 && id ? id : "");
    if (s_ctx != SV_CTX_PLACE) {

        UNLOCK();
        return;
    }
    if (place >= 0 && place == s_place) {
        s_place_lost_s = 0;
        if (!s_place_since_s) {
            s_place_since_s = now ? now : 1;
        }
    } else if (place >= 0) {

        s_place = place;
        s_place_since_s = now ? now : 1;
        s_place_lost_s = 0;
    } else if (s_place >= 0) {

        if (!s_place_lost_s) {
            s_place_lost_s = now ? now : 1;
        } else if (now - s_place_lost_s >= SV_PLACE_LOSS_S) {
            s_place = -1;
            s_place_since_s = 0;
            s_place_lost_s = 0;
        }
    }
    UNLOCK();
}

static bool still_since(uint32_t t)
{
    return s_place >= 0 && s_place_since_s && s_place_since_s <= t;
}

static int64_t div_round(int64_t a, int64_t b)
{
    return a >= 0 ? (a + b / 2) / b : -((-a + b / 2) / b);
}

static int64_t div_ceil(int64_t a, int64_t b)
{
    return a >= 0 ? (a + b - 1) / b : -((-a) / b);
}

static uint32_t clk_tol(const sv_rotclk_t *c, uint32_t n)
{
    const uint32_t j = c->jit_s ? c->jit_s : SV_ROT_JIT_S;
    const uint32_t span = c->span ? c->span : 1;
    return SV_ROT_TOL_S + j + (2u * j * n + span - 1) / span;
}

static int32_t clk_err(const sv_rotclk_t *c, uint32_t t, uint32_t *n_out)
{
    const int64_t d_ms = ((int64_t)t - (int64_t)c->ref_s) * 1000;
    const int64_t n = div_round(d_ms, c->period_ms);
    *n_out = (uint32_t)(n < 0 ? -n : n);
    return (int32_t)div_round(d_ms - n * (int64_t)c->period_ms, 1000);
}

typedef enum { CK_NONE = 0, CK_ON, CK_FITS, CK_OFF } clk_fit_t;

static clk_fit_t clk_check(const sv_rotclk_t *c, uint32_t L, uint32_t F)
{
    if (!c->period_ms || F < L) {
        return CK_NONE;
    }
    uint32_t n;
    const int32_t err = clk_err(c, F, &n);
    const uint32_t tol = clk_tol(c, n);
    if (F - L <= SV_ROT_SHARP_S) {
        return (uint32_t)abs(err) <= tol ? CK_ON : CK_OFF;
    }
    if ((uint64_t)(F - L + 2 * tol) * 1000 >= c->period_ms) {
        return CK_NONE;
    }
    const int64_t lo_ms = ((int64_t)L - (int64_t)tol - (int64_t)c->ref_s) * 1000;
    const int64_t k = div_ceil(lo_ms, c->period_ms);
    const int64_t g_ms = (int64_t)c->ref_s * 1000 + k * (int64_t)c->period_ms;
    return g_ms <= ((int64_t)F + tol) * 1000 ? CK_FITS : CK_OFF;
}

static bool clk_note(sv_rotclk_t *c, uint32_t L, uint32_t F)
{
    if (F < L || F - L > SV_ROT_SHARP_S) {
        return false;
    }
    const uint32_t t = F;
    if (!c->ref_s) {
        c->ref_s = c->last_s = t;
        return true;
    }
    const uint32_t d = t - c->last_s;
    if (!c->period_ms) {
        if (d >= SV_ROT_MIN_S && d <= SV_ROT_MAX_S) {
            c->ref_s = c->last_s;
            c->period_ms = d * 1000u;
            c->span = 1;
        } else {
            c->ref_s = t;
        }
        c->last_s = t;
        return true;
    }
    uint32_t n;
    const int32_t err = clk_err(c, t, &n);
    if (n >= 1 && (uint32_t)abs(err) <= clk_tol(c, n)) {

        if (n > c->span && n < UINT16_MAX) {
            c->period_ms = (uint32_t)(((int64_t)t - c->ref_s) * 1000 / n);
            c->span = (uint16_t)n;
        }
        const uint32_t e = (uint32_t)abs(err);
        if (e > c->jit_s || !c->jit_s) {
            c->jit_s = (uint8_t)(e < 1 ? 1 : e > 60 ? 60 : e);
        }
        if (c->on_time < UINT8_MAX) {
            c->on_time++;
        }
        c->missed = 0;
        c->last_s = t;
        return true;
    }

    if (!c->on_time && d >= SV_ROT_MIN_S && d < c->period_ms / 1000) {
        const uint32_t k = (c->period_ms + d * 500u) / (d * 1000u);
        if (k >= 2 && (uint32_t)abs((int32_t)(c->period_ms / 1000) - (int32_t)(k * d)) <=
                          clk_tol(c, 1)) {
            c->period_ms /= k;
            c->span = (uint16_t)(c->span * k);
            c->last_s = t;
            return true;
        }
    }

    if (c->on_time && ++c->missed < 2) {
        return false;
    }
    const uint32_t prev = c->last_s;
    memset(c, 0, sizeof(*c));
    c->last_s = t;
    if (d >= SV_ROT_MIN_S && d <= SV_ROT_MAX_S) {
        c->ref_s = prev;
        c->period_ms = d * 1000u;
        c->span = 1;
    } else {
        c->ref_s = t;
    }
    return true;
}

sv_clk_state_t sv_detect_clock_state(const sv_hit_t *h)
{
    if (!h || !h->random_addr) {
        return SV_CLK_NONE;
    }
    if (!h->clk.period_ms) {
        return SV_CLK_LEARNING;
    }
    return h->clk.on_time ? SV_CLK_LOCKED : SV_CLK_MEASURED;
}

bool sv_detect_next_change(const sv_hit_t *h, uint32_t *in_s, uint32_t *tol_s)
{
    if (!h || !h->random_addr || h->prior || !h->clk.period_ms) {
        return false;
    }
    const sv_rotclk_t *c = &h->clk;
    const uint32_t now = now_s();
    const int64_t d_ms = ((int64_t)now - c->ref_s) * 1000;
    const int64_t n = (d_ms < 0 ? 0 : d_ms / c->period_ms) + 1;
    const int64_t g_ms = (int64_t)c->ref_s * 1000 + n * (int64_t)c->period_ms;
    if (in_s) {
        *in_s = (uint32_t)((g_ms - (int64_t)now * 1000 + 999) / 1000);
    }
    if (tol_s) {
        *tol_s = clk_tol(c, (uint32_t)n);
    }
    return true;
}

const char *sv_link_name(uint8_t how)
{
    switch (how) {
    case SV_LINK_GAP:    return "gap and signal";
    case SV_LINK_CLOCK:  return "its clock";
    case SV_LINK_RETURN: return "return";
    case SV_LINK_REJOIN: return "rejoined by clock";
    default:             return "";
    }
}

typedef struct {
    int      nearest;
    uint32_t gap_s;
    int      db;
    const char *why;
    uint8_t  how;
    int      passed_over;
} link_miss_t;

static int link_candidate(const sv_hit_t *n, link_miss_t *miss, bool by_clock)
{
    int best = -1, lone = -1, n_long = 0, ret = -1, n_ret = 0;
    int clocked = -1, n_clocked = 0;
    uint32_t best_gap = UINT32_MAX;
    int best_db = INT32_MAX;
    miss->nearest = -1;
    miss->gap_s = UINT32_MAX;
    miss->db = 0;
    miss->why = "no other row of this shape";
    miss->how = SV_LINK_NONE;
    miss->passed_over = 0;
    for (int j = 0; j < s_n; j++) {
        const sv_hit_t *o = &s_hits[j];
        if (o == n || !o->random_addr || o->settling || o->prior || o->src != n->src ||
            o->shape != n->shape) {
            continue;
        }
        const int db = abs((int)o->rssi_last - (int)n->rssi_best);
        const bool overlap = o->last_s > n->first_s;
        const uint32_t gap = overlap ? 0 : n->first_s - o->last_s;
        const char *why = NULL;
        const clk_fit_t ck = overlap ? CK_NONE : clk_check(&o->clk, o->last_s, n->first_s);
        if (overlap) {
            why = "heard at the same time";
        } else if (by_clock && ck == CK_OFF && clk_locked(&o->clk)) {
            why = "off its rotation clock";
            miss->passed_over++;
        } else if (ck == CK_ON) {
            n_clocked++;
            clocked = j;
            if (miss->nearest < 0 || gap < miss->gap_s) {
                miss->nearest = j;
                miss->gap_s = gap;
                miss->db = db;
            }
            continue;
        } else if (gap > SV_LINK_LONG_S) {
            if (gap > SV_RETURN_S) {
                why = "quiet too long";
            } else if (!still_since(o->last_s)) {
                why = "gone a while, and the unit moved";
            } else if (db > SV_RETURN_DB) {
                why = "gone a while, signal too different";
            } else {
                n_ret++;
                ret = j;
                if (miss->nearest < 0 || gap < miss->gap_s) {
                    miss->nearest = j;
                    miss->gap_s = gap;
                    miss->db = db;
                }
                continue;
            }
        } else if (db > SV_LINK_DB) {
            why = "signal too different";
        }
        if (why) {
            if (miss->nearest < 0 || gap < miss->gap_s) {
                miss->nearest = j;
                miss->gap_s = gap;
                miss->db = db;
                miss->why = why;
            }
            continue;
        }
        if (gap <= SV_LINK_GAP_S &&
            (gap < best_gap || (gap == best_gap && db < best_db))) {
            best = j;
            best_gap = gap;
            best_db = db;
        }
        n_long++;
        lone = j;
        if (miss->nearest < 0 || gap < miss->gap_s) {
            miss->nearest = j;
            miss->gap_s = gap;
            miss->db = db;
        }
    }
    if (n_clocked == 1) {
        miss->how = SV_LINK_CLOCK;
        return clocked;
    }
    if (n_clocked > 1) {
        miss->why = "several rows due to change now";
        return -1;
    }
    if (best >= 0) {
        miss->how = SV_LINK_GAP;
        return best;
    }
    if (n_long + n_ret > 1) {
        miss->why = "several rows could be the old one";
        return -1;
    }
    if (n_long == 1) {
        miss->how = SV_LINK_GAP;
        return lone;
    }
    if (n_ret == 1) {
        miss->how = SV_LINK_RETURN;
        return ret;
    }
    return -1;
}

static void update_concurrency(void)
{
    for (int i = 0; i < s_n; i++) {
        sv_hit_t *h = &s_hits[i];
        if (!h->random_addr || h->prior) {
            continue;
        }
        const uint32_t p = h->addr_first_s;
        int c = 1;
        for (int j = 0; j < s_n; j++) {
            const sv_hit_t *o = &s_hits[j];
            if (j != i && o->random_addr && !o->prior && o->src == h->src &&
                o->shape == h->shape && o->addr_first_s <= p && o->last_s > p) {
                c++;
            }
        }
        if (c > h->peak_conc) {
            h->peak_conc = (uint8_t)(c > UINT8_MAX ? UINT8_MAX : c);
        }
    }
}

static void absorb(sv_hit_t *o, const sv_hit_t *n)
{
    o->prev_rotations = o->rotations;
    o->prev_clk = o->clk;
    o->prev_last_s = o->last_s;
    memcpy(o->prev_mac, o->mac, 6);
    memcpy(o->mac, n->mac, 6);
    o->prev_first_s = o->addr_first_s;
    o->addr_first_s = n->addr_first_s;
    if (n->peak_conc > o->peak_conc) {
        o->peak_conc = n->peak_conc;
    }
    if (o->rotations < UINT16_MAX) {
        o->rotations++;
    }
    s_rotations++;
    if (n->conf > o->conf) {
        o->cat = n->cat;
        o->conf = n->conf;
        memcpy(o->label, n->label, sizeof(o->label));
        memcpy(o->why, n->why, sizeof(o->why));
    }
    if (n->channel) {
        o->channel = n->channel;
    }
    if (n->name[0]) {
        memcpy(o->name, n->name, sizeof(o->name));
    }
    if (!o->vendor[0]) {
        memcpy(o->vendor, n->vendor, sizeof(o->vendor));
    }
    if (n->appearance) {
        o->appearance = n->appearance;
    }
    o->ctx_mask |= n->ctx_mask;
    if (n->has_pos && (!o->has_pos || n->rssi_best >= o->rssi_best)) {
        o->has_pos = true;
        o->lat_e7 = n->lat_e7;
        o->lon_e7 = n->lon_e7;
    }
    if (n->rssi_best > o->rssi_best) {
        o->rssi_best = n->rssi_best;
    }
    o->rssi_last = n->rssi_last;
    o->last_s = n->last_s;
    if (n->last_utc) {
        o->last_utc = n->last_utc;
    }
    if (!o->first_utc) {
        o->first_utc = n->first_utc;
    }
    o->count = (uint16_t)((uint32_t)o->count + n->count > UINT16_MAX
                              ? UINT16_MAX : o->count + n->count);
    o->unread = o->unread || n->unread;

    if (s_focus_on && o->src == s_focus_src && memcmp(o->prev_mac, s_focus_mac, 6) == 0) {
        memcpy(s_focus_mac, o->mac, 6);
    }
}

static bool undo_return(int k, int32_t off_s)
{
    if (s_n >= SV_HITS_MAX) {
        return false;
    }
    sv_hit_t *y = &s_hits[s_n++];
    sv_hit_t *p = &s_hits[k];
    *y = *p;
    y->first_s = y->addr_first_s;
    y->rotations = 0;
    y->last_link = SV_LINK_NONE;
    memset(&y->clk, 0, sizeof(y->clk));
    memset(&y->prev_clk, 0, sizeof(y->prev_clk));
    y->clk_new = false;
    memset(y->prev_mac, 0, 6);
    y->settling = false;
    y->unread = true;
    y->count = 1;
    y->saved = -1;
    y->save_dirty = false;
    y->peak_conc = 1;

    memcpy(p->mac, p->prev_mac, 6);
    memset(p->prev_mac, 0, 6);
    p->addr_first_s = p->prev_first_s;
    p->last_s = p->prev_last_s;
    p->rotations = p->prev_rotations;
    p->clk = p->prev_clk;
    p->last_link = SV_LINK_NONE;
    want_save(p);
    if (s_rotations) {
        s_rotations--;
    }
    if (s_returns) {
        s_returns--;
    }
    s_unlinked++;
    ESP_LOGW(TAG, "return undone: %02X:%02X:%02X:%02X:%02X:%02X changed address %lds "
                  "off the clock of the device it was taken for",
             y->mac[0], y->mac[1], y->mac[2], y->mac[3], y->mac[4], y->mac[5], (long)off_s);
    return true;
}

static int rejoin_candidate(int xi, int32_t *err_out, uint32_t *n_out)
{
    const sv_hit_t *x = &s_hits[xi];
    if (!x->random_addr || x->prior || x->settling || !x->clk.last_s) {
        return -1;
    }
    int found = -1, n_found = 0;
    for (int j = 0; j < s_n; j++) {
        const sv_hit_t *y = &s_hits[j];
        if (j == xi || !y->random_addr || y->settling || y->prior || y->src != x->src ||
            y->shape != x->shape || y->last_s >= x->first_s) {
            continue;
        }

        const sv_rotclk_t *c = clk_locked(&y->clk) ? &y->clk
                             : clk_locked(&x->clk) ? &x->clk : NULL;
        const uint32_t gap = x->first_s - y->last_s;
        if (!c || !y->clk.last_s) {

            const uint32_t per = x->clk.period_ms ? x->clk.period_ms / 1000 : SV_ROT_MAX_S;
            if (gap <= SV_ROT_REJOIN_N * per) {
                return -1;
            }
            continue;
        }
        if (gap > SV_ROT_REJOIN_N * (c->period_ms / 1000)) {
            continue;
        }
        const uint32_t t = c == &y->clk ? x->clk.last_s : y->clk.last_s;
        const sv_rotclk_t *o = c == &y->clk ? &x->clk : &y->clk;
        uint32_t n;
        const int32_t err = clk_err(c, t, &n);
        const uint32_t tol = clk_tol(c, n);
        if (n > SV_ROT_REJOIN_N || (uint64_t)tol * SV_ROT_REJOIN_DIV * 1000 > c->period_ms ||
            (uint32_t)abs(err) > tol) {
            continue;
        }

        if (o->period_ms &&
            (uint32_t)abs((int32_t)o->period_ms - (int32_t)c->period_ms) > c->period_ms / 30) {
            continue;
        }
        found = j;
        *err_out = err;
        *n_out = n;
        n_found++;
    }
    return n_found == 1 ? found : -1;
}

static void rejoin(sv_hit_t *y, const sv_hit_t *x)
{
    const sv_rotclk_t yc = y->clk;
    const uint16_t yr = y->rotations;
    absorb(y, x);
    y->rotations = (uint16_t)((uint32_t)yr + x->rotations + 1 > UINT16_MAX
                                  ? UINT16_MAX : yr + x->rotations + 1);
    y->clk = x->clk;

    sv_rotclk_t *c = &y->clk;
    if (yc.ref_s && c->period_ms && c->last_s > yc.ref_s) {
        const int64_t d_ms = ((int64_t)c->last_s - yc.ref_s) * 1000;
        const int64_t n = div_round(d_ms, c->period_ms);
        if (n > c->span && n < UINT16_MAX) {
            c->ref_s = yc.ref_s;
            c->period_ms = (uint32_t)(d_ms / n);
            c->span = (uint16_t)n;
        }
    }
    c->on_time = (uint8_t)(c->on_time + yc.on_time > UINT8_MAX ? UINT8_MAX
                                                               : c->on_time + yc.on_time);
    if (yc.jit_s > c->jit_s) {
        c->jit_s = yc.jit_s;
    }
    y->clk_new = false;
    y->last_link = SV_LINK_REJOIN;
    s_rejoins++;

    if (x->saved >= 0) {
        if (y->saved < 0) {
            y->saved = x->saved;
        } else {
            s_erase_slots |= 1u << x->saved;
            s_slot_used[x->saved] = false;
        }
    }
    want_save(y);
}

#define TICK_EV_MAX 8

void sv_detect_tick(void)
{
    if (!s_hits) {
        return;
    }

    EXT_RAM_BSS_ATTR static sv_hit_t alerts[TICK_EV_MAX];
    static struct { uint8_t old[6], neu[6], src; } rots[TICK_EV_MAX];
    int n_alert = 0, n_rot = 0;
    const uint32_t now = now_s();

    LOCK();
    update_concurrency();
    for (int i = 0; i < s_n && n_alert < TICK_EV_MAX && n_rot < TICK_EV_MAX;) {
        sv_hit_t *h = &s_hits[i];
        if (!h->settling || now - h->first_s < SV_SETTLE_S) {
            i++;
            continue;
        }
        link_miss_t miss;
        int j = link_candidate(h, &miss, true);
        if (j < 0 && miss.passed_over) {

            j = link_candidate(h, &miss, false);
        }
        if (j < 0) {
            if (miss.nearest >= 0) {
                const sv_hit_t *m = &s_hits[miss.nearest];
                ESP_LOGI(TAG, "no link: %s %02X:%02X:%02X:%02X:%02X:%02X is new - "
                              "nearest %02X:%02X:%02X:%02X:%02X:%02X quiet %lus, "
                              "%d dB apart: %s",
                         sv_cat_short(h->cat), h->mac[0], h->mac[1], h->mac[2],
                         h->mac[3], h->mac[4], h->mac[5], m->mac[0], m->mac[1],
                         m->mac[2], m->mac[3], m->mac[4], m->mac[5],
                         (unsigned long)miss.gap_s, miss.db, miss.why);
            } else {
                ESP_LOGI(TAG, "no link: %s %02X:%02X:%02X:%02X:%02X:%02X is new - %s",
                         sv_cat_short(h->cat), h->mac[0], h->mac[1], h->mac[2],
                         h->mac[3], h->mac[4], h->mac[5], miss.why);
            }
            h->settling = false;
            want_save(h);
            if (h->conf >= s_alert_min && s_alert) {
                alerts[n_alert++] = *h;
            }
            i++;
            continue;
        }
        sv_hit_t *o = &s_hits[j];
        if (o->last_link == SV_LINK_RETURN && clk_locked(&o->clk) &&
            clk_check(&o->clk, o->last_s, h->first_s) == CK_OFF) {
            uint32_t per;
            const int32_t off = clk_err(&o->clk, h->first_s, &per);
            if (undo_return(j, off)) {

                i++;
                continue;
            }
        }
        const uint32_t gap = h->first_s - o->last_s;
        const uint32_t quiet_from = o->last_s;
        const int db = abs((int)o->rssi_last - (int)h->rssi_best);
        absorb(o, h);
        want_save(o);
        o->last_link = miss.how;
        if (miss.how == SV_LINK_RETURN) {
            s_returns++;
        } else if (miss.how == SV_LINK_CLOCK) {
            s_on_clock++;
        }
        if (clk_note(&o->clk, quiet_from, h->first_s)) {
            o->clk_new = true;
        }
        memcpy(rots[n_rot].old, o->prev_mac, 6);
        memcpy(rots[n_rot].neu, o->mac, 6);
        rots[n_rot].src = o->src;
        n_rot++;
        ESP_LOGI(TAG, "%s: %s %02X:%02X:%02X:%02X:%02X:%02X -> "
                      "%02X:%02X:%02X:%02X:%02X:%02X quiet %lus, %d dB "
                      "(%u on this device) clock %lu.%lus x%u, %u on time",
                 miss.how == SV_LINK_RETURN ? "return"
                 : miss.how == SV_LINK_CLOCK ? "rotation on clock" : "rotation",
                 sv_cat_short(o->cat),
                 o->prev_mac[0], o->prev_mac[1],
                 o->prev_mac[2], o->prev_mac[3], o->prev_mac[4], o->prev_mac[5],
                 o->mac[0], o->mac[1], o->mac[2], o->mac[3], o->mac[4], o->mac[5],
                 (unsigned long)gap, db, (unsigned)o->rotations,
                 (unsigned long)(o->clk.period_ms / 1000),
                 (unsigned long)(o->clk.period_ms % 1000 / 100), (unsigned)o->clk.span,
                 (unsigned)o->clk.on_time);

        s_hits[i] = s_hits[--s_n];
    }

    for (int i = 0; i < s_n && n_rot < TICK_EV_MAX;) {
        sv_hit_t *x = &s_hits[i];
        if (!x->clk_new) {
            i++;
            continue;
        }
        x->clk_new = false;
        int32_t err = 0;
        uint32_t per = 0;
        const int j = rejoin_candidate(i, &err, &per);
        if (j < 0) {
            i++;
            continue;
        }
        sv_hit_t *y = &s_hits[j];
        const uint32_t gap = x->first_s - y->last_s;
        rejoin(y, x);
        memcpy(rots[n_rot].old, y->prev_mac, 6);
        memcpy(rots[n_rot].neu, y->mac, 6);
        rots[n_rot].src = y->src;
        n_rot++;
        ESP_LOGI(TAG, "rejoin: %s %02X:%02X:%02X:%02X:%02X:%02X is "
                      "%02X:%02X:%02X:%02X:%02X:%02X back after %lus, on its clock "
                      "%lds over %lu periods (%u on this device)",
                 sv_cat_short(y->cat), y->mac[0], y->mac[1], y->mac[2], y->mac[3],
                 y->mac[4], y->mac[5], y->prev_mac[0], y->prev_mac[1], y->prev_mac[2],
                 y->prev_mac[3], y->prev_mac[4], y->prev_mac[5], (unsigned long)gap,
                 (long)err, (unsigned long)per, (unsigned)y->rotations);
        s_hits[i] = s_hits[--s_n];
    }
    UNLOCK();

    flush_saves(now);

    for (int k = 0; k < n_rot; k++) {
        if (s_rotate) {
            s_rotate(rots[k].old, rots[k].neu, rots[k].src);
        }
    }
    for (int k = 0; k < n_alert; k++) {
        s_alert(&alerts[k]);
    }
}

void sv_detect_set_rotate_cb(sv_rotate_fn fn)
{
    s_rotate = fn;
}

void sv_detect_mark_read(void)
{
    if (!s_hits) {
        return;
    }
    LOCK();
    for (int i = 0; i < s_n; i++) {
        s_hits[i].unread = false;
    }
    UNLOCK();
}

void sv_detect_clear(void)
{
    if (!s_hits) {
        return;
    }
    LOCK();
    s_n = 0;
    s_full = false;
    s_rotations = s_unlinked = s_returns = s_on_clock = s_rejoins = 0;
    s_erase_slots = 0;
    memset(s_slot_used, 0, sizeof(s_slot_used));
    memset(s_slot_seq, 0, sizeof(s_slot_seq));
    UNLOCK();
    erase_saved();
    ESP_LOGI(TAG, "detection table cleared, saved detections erased");
}

void sv_detect_focus(const uint8_t mac[6], uint8_t src)
{
    if (!s_lock || !mac) {
        return;
    }
    LOCK();
    memcpy(s_focus_mac, mac, 6);
    s_focus_src = src;
    s_focus_on = true;
    s_ring_n = 0;
    s_ring_head = 0;
    s_ring_last_us = 0;
    s_ring_best = INT8_MIN;
    s_fast_x10 = s_slow_x10 = 0;
    UNLOCK();
}

void sv_detect_unfocus(void)
{
    if (!s_lock) {
        return;
    }
    LOCK();
    s_focus_on = false;
    UNLOCK();
}

bool sv_detect_focused(uint8_t mac_out[6], uint8_t *src_out)
{
    if (!s_lock) {
        return false;
    }
    LOCK();
    const bool on = s_focus_on;
    if (on) {
        if (mac_out) {
            memcpy(mac_out, s_focus_mac, 6);
        }
        if (src_out) {
            *src_out = s_focus_src;
        }
    }
    UNLOCK();
    return on;
}

void sv_detect_locate(sv_locate_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!s_lock) {
        return;
    }
    LOCK();
    out->n = s_ring_n;
    const int start = (s_ring_head - s_ring_n + SV_LOCATE_HIST) % SV_LOCATE_HIST;
    for (int i = 0; i < s_ring_n; i++) {
        out->rssi[i] = s_ring[(start + i) % SV_LOCATE_HIST];
    }
    out->last_age_ms = s_ring_last_us
        ? (uint32_t)((esp_timer_get_time() - s_ring_last_us) / 1000)
        : UINT32_MAX;
    out->best = s_ring_best;
    out->fast_x10 = (int16_t)s_fast_x10;
    out->slow_x10 = (int16_t)s_slow_x10;
    UNLOCK();
}

void sv_detect_set_alert_cb(sv_alert_fn fn, uint8_t min_conf)
{
    s_alert = fn;
    s_alert_min = min_conf;
}
