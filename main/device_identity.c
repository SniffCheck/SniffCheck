#include "device_identity.h"
#include "sc_nvs.h"

#include <stdlib.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "nvs.h"

#include "eui_db.h"
#include "frame_parser.h"
#include "probe_frame_ring.h"
#include "probe_req_log.h"

static const char *TAG = "sc_ident";

#define IDENT_NVS_NS    "identdb"
#define IDENT_NVS_BLOB  "ids"

#define IDENT_SCHEMA_VER  2
#define IDENT_MAGIC       0x1D

#define IDENT_MIN_PNL       2

#define IDENT_MATCH_PCT     50

#define IDENT_MIN_WEIGHT    5

typedef struct __attribute__((packed)) {
    uint32_t hash;
    uint8_t  weight;
} pnl_t;

typedef struct __attribute__((packed)) {
    uint32_t ie_hash;
    uint8_t  ie_sig_version;
    pnl_t    pnl[IDENT_PNL_MAX];
    uint8_t  pnl_n;
    uint8_t  mac_last[6];
    uint8_t  mac_universal[6];
    char     name[IDENT_NAME_MAX];
    uint16_t nets;
    uint16_t addrs;
    uint16_t scans;
    uint16_t sessions;
    uint32_t first_boot;
    uint32_t last_boot;
    uint8_t  env_mask;
    uint8_t  flags;
    uint8_t  used;
} rec_t;

static EXT_RAM_BSS_ATTR struct {
    rec_t    rec[IDENT_MAX];
    uint8_t  count;
    uint32_t boot;
    uint16_t matched, created, unlinkable, dropped_full;
} S;

static EXT_RAM_BSS_ATTR ident_record_t s_view;

static uint16_t ident_crc16(const uint8_t *d, size_t n)
{
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)d[i] << 8;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

typedef struct __attribute__((packed)) {
    uint8_t  magic, schema_ver, count, pad;
    rec_t    rec[IDENT_MAX];
    uint16_t crc;
} ident_persist_t;

static void persist_save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(IDENT_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    ident_persist_t *pp = calloc(1, sizeof(*pp));
    if (!pp) { nvs_close(h); return; }
    pp->magic = IDENT_MAGIC;
    pp->schema_ver = IDENT_SCHEMA_VER;
    pp->count = S.count;
    memcpy(pp->rec, S.rec, sizeof(pp->rec));
    pp->crc = ident_crc16((const uint8_t *)pp, sizeof(*pp) - sizeof(pp->crc));

    esp_err_t err = nvs_set_blob(h, IDENT_NVS_BLOB, pp, sizeof(*pp));
    if (err != ESP_OK) ESP_LOGW(TAG, "save failed: %s", esp_err_to_name(err));
    else nvs_commit(h);
    free(pp);
    nvs_close(h);
}

static void persist_load(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(IDENT_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    ident_persist_t *pp = calloc(1, sizeof(*pp));
    if (!pp) { nvs_close(h); return; }
    size_t len = sizeof(*pp);
    esp_err_t err = nvs_get_blob(h, IDENT_NVS_BLOB, pp, &len);
    nvs_close(h);
    if (err != ESP_OK || len != sizeof(*pp)) { free(pp); return; }
    if (pp->magic != IDENT_MAGIC || pp->schema_ver != IDENT_SCHEMA_VER) {
        ESP_LOGI(TAG, "stored ledger is schema %u, this build is %u — dropped",
                 pp->schema_ver, IDENT_SCHEMA_VER);
        free(pp);
        return;
    }
    if (ident_crc16((const uint8_t *)pp, sizeof(*pp) - sizeof(pp->crc)) != pp->crc) {
        ESP_LOGW(TAG, "stored ledger failed CRC — dropped");
        free(pp);
        return;
    }
    memcpy(S.rec, pp->rec, sizeof(S.rec));
    S.count = pp->count > IDENT_MAX ? IDENT_MAX : pp->count;
    free(pp);

    uint8_t keep = 0;
    for (uint8_t i = 0; i < S.count; i++) {
        rec_t *r = &S.rec[i];
        if (!r->used) continue;
        if (r->ie_hash && r->ie_sig_version != IE_SIG_VERSION) continue;
        if (keep != i) S.rec[keep] = *r;
        keep++;
    }
    if (keep != S.count)
        ESP_LOGI(TAG, "dropped %u record(s) from an older fingerprint scheme",
                 (unsigned)(S.count - keep));
    S.count = keep;
    for (uint8_t i = S.count; i < IDENT_MAX; i++) memset(&S.rec[i], 0, sizeof(S.rec[i]));
}

static uint32_t ssid_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h;
}

static uint8_t ssid_weight(ssid_category_t cat)
{
    switch (cat) {
    case SSID_CAT_PII:       return 4;
    case SSID_CAT_CORPORATE: return 4;
    case SSID_CAT_HOTEL:     return 2;
    case SSID_CAT_AIRPORT:   return 2;
    case SSID_CAT_ISP:       return 1;
    case SSID_CAT_GENERIC:   return 1;
    case SSID_CAT_HIDDEN:    return 1;
    default:                 return 3;
    }
}

typedef struct {
    uint8_t  mac[6];
    uint32_t ie_hash;
    uint8_t  ie_sig_version;
    char     name[IDENT_NAME_MAX];
    pnl_t    pnl[IDENT_PNL_MAX];
    uint8_t  pnl_n;
    uint16_t nets;
    bool     randomized;
} obs_t;

static void obs_add_ssid(obs_t *o, const char *ssid, ssid_category_t cat)
{
    uint32_t h = ssid_hash(ssid);
    uint8_t  w = ssid_weight(cat);

    for (uint8_t i = 0; i < o->pnl_n; i++)
        if (o->pnl[i].hash == h) return;

    o->nets++;

    if (o->pnl_n < IDENT_PNL_MAX) {
        o->pnl[o->pnl_n].hash   = h;
        o->pnl[o->pnl_n].weight = w;
        o->pnl_n++;
        return;
    }
    uint8_t worst = 0;
    for (uint8_t i = 1; i < IDENT_PNL_MAX; i++)
        if (o->pnl[i].weight < o->pnl[worst].weight) worst = i;
    if (o->pnl[worst].weight < w) {
        o->pnl[worst].hash   = h;
        o->pnl[worst].weight = w;
    }
}

static uint32_t ie_hash_for(const uint8_t mac[6])
{
    uint16_t n = probe_frame_ring_count_for_mac(mac, false);
    for (uint16_t i = 0; i < n; i++) {
        const probe_frame_t *f = probe_frame_ring_nth_for_mac(mac, false, i);
        if (f && f->ie_hash) return f->ie_hash;
    }
    return 0;
}

static rec_t *find_universal(const uint8_t mac[6])
{
    for (uint8_t i = 0; i < S.count; i++)
        if ((S.rec[i].flags & IDENT_F_UNIVERSAL) &&
            memcmp(S.rec[i].mac_universal, mac, 6) == 0) return &S.rec[i];
    return NULL;
}

static uint8_t pnl_overlap(const pnl_t *a, uint8_t an,
                           const pnl_t *b, uint8_t bn,
                           uint16_t *distinct_out)
{
    uint16_t inter = 0, uni = 0, distinct = 0;

    for (uint8_t i = 0; i < an; i++) {
        bool shared = false;
        for (uint8_t j = 0; j < bn; j++)
            if (a[i].hash == b[j].hash) { shared = true; break; }
        uni += a[i].weight;
        if (shared) {
            inter += a[i].weight;

            if (a[i].weight >= 2) distinct += a[i].weight;
        }
    }
    for (uint8_t j = 0; j < bn; j++) {
        bool shared = false;
        for (uint8_t i = 0; i < an; i++)
            if (b[j].hash == a[i].hash) { shared = true; break; }
        if (!shared) uni += b[j].weight;
    }

    if (distinct_out) *distinct_out = distinct;
    if (!uni) return 0;
    return (uint8_t)((inter * 100u) / uni);
}

static rec_t *find_randomized(const obs_t *o)
{
    if (!o->ie_hash || o->pnl_n < IDENT_MIN_PNL) return NULL;

    rec_t   *best = NULL;
    uint8_t  best_pct = 0;

    for (uint8_t i = 0; i < S.count; i++) {
        rec_t *r = &S.rec[i];
        if (r->ie_hash != o->ie_hash) continue;
        if (r->ie_sig_version != o->ie_sig_version) continue;
        if (r->pnl_n < IDENT_MIN_PNL) continue;

        uint16_t distinct = 0;
        uint8_t pct = pnl_overlap(o->pnl, o->pnl_n, r->pnl, r->pnl_n, &distinct);
        if (pct < IDENT_MATCH_PCT) continue;
        if (distinct < IDENT_MIN_WEIGHT) continue;
        if (pct > best_pct) { best_pct = pct; best = r; }
    }
    return best;
}

static void merge_pnl(rec_t *r, const obs_t *o)
{
    for (uint8_t i = 0; i < o->pnl_n; i++) {
        bool have = false;
        for (uint8_t j = 0; j < r->pnl_n; j++)
            if (r->pnl[j].hash == o->pnl[i].hash) { have = true; break; }
        if (have) continue;

        if (r->pnl_n < IDENT_PNL_MAX) {
            r->pnl[r->pnl_n++] = o->pnl[i];
            continue;
        }
        uint8_t worst = 0;
        for (uint8_t j = 1; j < IDENT_PNL_MAX; j++)
            if (r->pnl[j].weight < r->pnl[worst].weight) worst = j;
        if (r->pnl[worst].weight < o->pnl[i].weight) r->pnl[worst] = o->pnl[i];
    }
}

static void record_fold(rec_t *r, const obs_t *o, int8_t env_idx, bool fresh)
{
    bool new_addr = fresh || memcmp(r->mac_last, o->mac, 6) != 0;

    if (fresh) {
        memset(r, 0, sizeof(*r));
        r->used           = 1;
        r->ie_hash        = o->randomized ? o->ie_hash : 0;
        r->ie_sig_version = o->ie_sig_version;
        r->first_boot     = S.boot;
        r->sessions       = 1;
        r->addrs          = 0;
    } else if (r->last_boot != S.boot) {
        r->sessions++;
    }

    memcpy(r->mac_last, o->mac, 6);
    if (!o->randomized) {
        memcpy(r->mac_universal, o->mac, 6);
        r->flags |= IDENT_F_UNIVERSAL;
    } else {
        r->flags |= IDENT_F_RANDOMIZED;

        if (!r->ie_hash && o->ie_hash) {
            r->ie_hash        = o->ie_hash;
            r->ie_sig_version = o->ie_sig_version;
        }
    }

    if (new_addr) r->addrs++;
    r->scans++;
    r->last_boot = S.boot;

    if (o->name[0] && !r->name[0]) {
        strncpy(r->name, o->name, IDENT_NAME_MAX - 1);
        r->name[IDENT_NAME_MAX - 1] = '\0';
    }

    merge_pnl(r, o);
    if (o->nets > r->nets) r->nets = o->nets;

    if (env_idx >= 0 && env_idx < 8) r->env_mask |= (uint8_t)(1u << env_idx);
}

static rec_t *record_alloc(void)
{
    if (S.count < IDENT_MAX) return &S.rec[S.count++];

    rec_t *victim = NULL;
    for (uint8_t i = 0; i < S.count; i++) {
        rec_t *r = &S.rec[i];
        if (r->flags & IDENT_F_PINNED) continue;
        if (!victim ||
            r->sessions < victim->sessions ||
            (r->sessions == victim->sessions && r->last_boot < victim->last_boot))
            victim = r;
    }
    return victim;
}

void ident_fold_scan(int8_t env_idx, bool env_known)
{
    if (!env_known) env_idx = -1;

    S.matched = S.created = S.unlinkable = S.dropped_full = 0;

    static EXT_RAM_BSS_ATTR obs_t obs[IDENT_MAX * 2];
    uint16_t obs_n = 0;

    for (uint16_t i = 0; i < probe_req_log_entry_count(); i++) {
        const probe_req_log_entry_t *e = probe_req_log_entry_at(i);
        if (!e) continue;

        obs_t *o = NULL;
        for (uint16_t k = 0; k < obs_n; k++)
            if (memcmp(obs[k].mac, e->src_mac, 6) == 0) { o = &obs[k]; break; }
        if (!o) {
            if (obs_n >= (uint16_t)(sizeof(obs) / sizeof(obs[0]))) continue;
            o = &obs[obs_n++];
            memset(o, 0, sizeof(*o));
            memcpy(o->mac, e->src_mac, 6);
            o->randomized = mac_is_laa(e->src_mac);
        }

        if (e->device_name[0] && !o->name[0]) {
            strncpy(o->name, e->device_name, IDENT_NAME_MAX - 1);
            o->name[IDENT_NAME_MAX - 1] = '\0';
        }

        if (!e->ssid[0] || e->local_visible) continue;
        obs_add_ssid(o, e->ssid, e->category);
    }

    for (uint16_t k = 0; k < obs_n; k++) {
        obs_t *o = &obs[k];

        if (o->randomized) {
            o->ie_hash        = ie_hash_for(o->mac);
            o->ie_sig_version = IE_SIG_VERSION;
        }

        rec_t *r = NULL;
        bool   fresh = false;

        if (!o->randomized) {
            r = find_universal(o->mac);
            if (!r) { r = record_alloc(); fresh = true; }
        } else {
            r = find_randomized(o);
            if (!r) {

                if (!o->ie_hash || o->pnl_n < IDENT_MIN_PNL) {
                    S.unlinkable++;
                    continue;
                }
                r = record_alloc();
                fresh = true;
            }
        }

        if (!r) { S.dropped_full++; continue; }

        if (fresh) S.created++; else S.matched++;
        record_fold(r, o, env_idx, fresh);
    }

    if (S.matched || S.created)
        persist_save();

    ESP_LOGI(TAG, "fold: %u matched, %u new, %u unlinkable, %u dropped (full), "
                  "%u held",
             S.matched, S.created, S.unlinkable, S.dropped_full, S.count);
}

void ident_init(uint32_t boot_count)
{
    memset(&S, 0, sizeof(S));
    S.boot = boot_count;
    persist_load();
    ESP_LOGI(TAG, "ledger: %u identities restored", S.count);
}

uint8_t ident_count(void) { return S.count; }

static const ident_record_t *view_of(const rec_t *r)
{
    memset(&s_view, 0, sizeof(s_view));
    s_view.ie_hash = r->ie_hash;
    memcpy(s_view.mac_last, r->mac_last, 6);
    memcpy(s_view.mac_universal, r->mac_universal, 6);
    memcpy(s_view.name, r->name, IDENT_NAME_MAX);
    s_view.nets       = r->nets;
    s_view.addrs      = r->addrs;
    s_view.scans      = r->scans;
    s_view.sessions   = r->sessions;
    s_view.first_boot = r->first_boot;
    s_view.last_boot  = r->last_boot;
    s_view.env_mask   = r->env_mask;
    s_view.flags      = r->flags;
    return &s_view;
}

const ident_record_t *ident_at(uint8_t idx)
{
    if (idx >= S.count) return NULL;
    return view_of(&S.rec[idx]);
}

int8_t ident_of_mac(const uint8_t mac[6])
{
    for (uint8_t i = 0; i < S.count; i++)
        if (memcmp(S.rec[i].mac_last, mac, 6) == 0) return (int8_t)i;

    if (!mac_is_laa(mac)) {
        for (uint8_t i = 0; i < S.count; i++)
            if ((S.rec[i].flags & IDENT_F_UNIVERSAL) &&
                memcmp(S.rec[i].mac_universal, mac, 6) == 0) return (int8_t)i;
    }
    return -1;
}

void ident_stats(ident_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->count       = S.count;
    out->matched     = S.matched;
    out->created     = S.created;
    out->unlinkable  = S.unlinkable;
    out->dropped_full = S.dropped_full;
    out->at_capacity = (S.count >= IDENT_MAX);
    for (uint8_t i = 0; i < S.count; i++) {
        if (S.rec[i].sessions > 1) out->recurring++;
        uint8_t m = S.rec[i].env_mask, bits = 0;
        while (m) { bits += (uint8_t)(m & 1u); m >>= 1; }
        if (bits > 1) out->multi_env++;
    }
}

int ident_in_env(int8_t env_idx, const ident_record_t **out, int max)
{
    if (env_idx < 0 || env_idx >= 8 || !out || max <= 0) return 0;
    uint8_t want = (uint8_t)(1u << env_idx);

    static EXT_RAM_BSS_ATTR ident_record_t page[IDENT_MAX];
    uint8_t idx[IDENT_MAX], n = 0;

    for (uint8_t i = 0; i < S.count; i++)
        if (S.rec[i].env_mask & want) idx[n++] = i;

    for (uint8_t i = 1; i < n; i++) {
        uint8_t v = idx[i], j = i;
        while (j && S.rec[idx[j - 1]].scans < S.rec[v].scans) { idx[j] = idx[j - 1]; j--; }
        idx[j] = v;
    }

    int w = 0;
    for (uint8_t i = 0; i < n && w < max; i++, w++) {
        page[w] = *view_of(&S.rec[idx[i]]);
        out[w]  = &page[w];
    }
    return w;
}

void ident_forget(uint8_t idx)
{
    if (idx >= S.count) return;
    for (uint8_t i = idx; i + 1 < S.count; i++) S.rec[i] = S.rec[i + 1];
    S.count--;
    memset(&S.rec[S.count], 0, sizeof(S.rec[S.count]));
    persist_save();
}

void ident_pin(uint8_t idx, bool pin)
{
    if (idx >= S.count) return;
    if (pin) S.rec[idx].flags |= IDENT_F_PINNED;
    else     S.rec[idx].flags &= (uint8_t)~IDENT_F_PINNED;
    persist_save();
}

void ident_reset(void)
{
    memset(S.rec, 0, sizeof(S.rec));
    S.count = 0;
    persist_save();
}
