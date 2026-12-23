#include "tds3_model.h"

#include <stddef.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "tds3_eui.h"

static const char *TAG = "tds3_model";

static tds3_ap_t  *s_aps;
static tds3_ble_t *s_bles;
static uint16_t s_nap, s_nble;
static bool s_ap_full, s_ble_full;

static tds3_session_t s_hist[TDS3_MODEL_HIST];
static uint16_t s_nhist;

static tds3_tracker_t s_trk[TDS3_MODEL_TRACKERS];
static tds3_drone_t   s_drn[TDS3_MODEL_DRONES];
static uint16_t s_ntrk, s_ndrn;

static tds3_cluster_t s_cl[TDS3_MODEL_CLUSTERS];
static uint16_t s_ncl;

static SemaphoreHandle_t s_lock;

#define LOCK()   xSemaphoreTake(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGive(s_lock)

esp_err_t tds3_model_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    if (!s_lock) {
        return ESP_ERR_NO_MEM;
    }

    s_aps = heap_caps_calloc(TDS3_MODEL_APS, sizeof(*s_aps), MALLOC_CAP_SPIRAM);
    s_bles = heap_caps_calloc(TDS3_MODEL_BLES, sizeof(*s_bles), MALLOC_CAP_SPIRAM);
    if (!s_aps || !s_bles) {

        ESP_LOGE(TAG, "no PSRAM for the session tables - summary will stay empty");
        return ESP_ERR_NO_MEM;
    }

    ESP_LOGI(TAG, "session tables: %d APs + %d BLE in PSRAM (%u KB)",
             TDS3_MODEL_APS, TDS3_MODEL_BLES,
             (unsigned)((TDS3_MODEL_APS * sizeof(*s_aps) +
                         TDS3_MODEL_BLES * sizeof(*s_bles)) / 1024));
    return ESP_OK;
}

static void sanitize(char *dst, size_t dstlen, const char *src, size_t n)
{
    size_t out = 0;
    for (size_t i = 0; i < n && out + 1 < dstlen; i++) {
        const unsigned char c = (unsigned char)src[i];
        dst[out++] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    dst[out] = 0;
}

static int find_ap(const uint8_t bssid[6])
{
    for (int i = 0; i < s_nap; i++) {
        if (memcmp(s_aps[i].bssid, bssid, 6) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_ble(const uint8_t addr[6])
{
    for (int i = 0; i < s_nble; i++) {
        if (memcmp(s_bles[i].addr, addr, 6) == 0) {
            return i;
        }
    }
    return -1;
}

#define HAS_FIELD(len, type, field) \
    ((len) >= (uint8_t)(offsetof(type, field) + sizeof(((type *)0)->field)))

void tds3_model_add_ap(const nr_ap_t *a, uint8_t len)
{
    if (!s_aps || !a) {
        return;
    }
    LOCK();
    int i = find_ap(a->bssid);
    if (i < 0) {
        if (s_nap >= TDS3_MODEL_APS) {

            s_ap_full = true;
            UNLOCK();
            return;
        }
        i = s_nap++;
        memset(&s_aps[i], 0, sizeof(s_aps[i]));
        memcpy(s_aps[i].bssid, a->bssid, 6);
        s_aps[i].rssi = INT8_MIN;

    }

    tds3_ap_t *e = &s_aps[i];
    e->seen++;
    e->channel = a->channel;
    e->band_5g = a->band_5g;

    if (a->rssi > e->rssi) {
        e->rssi = a->rssi;
    }

    if (a->ssid_len && (a->ssid_len > e->ssid_len)) {
        e->ssid_len = a->ssid_len > 32 ? 32 : a->ssid_len;
        sanitize(e->ssid, sizeof(e->ssid), a->ssid, e->ssid_len);
    }

    if (HAS_FIELD(len, nr_ap_t, vendor)) {
        e->scored = true;
        e->device_class = a->device_class;
        e->threat_level = a->threat_level;
        e->identity_score = a->identity_score;
        e->identity_conf = a->identity_conf;
        e->auth = a->auth;
        e->ap_flags = a->ap_flags;
        e->radio_count = a->radio_count;
        e->rules = a->rules;
        e->eui_flags = a->eui_flags;
        e->hit_count = a->hit_count;

        char wire[sizeof(a->vendor) + 1];
        sanitize(wire, sizeof(wire), a->vendor,
                 strnlen(a->vendor, sizeof(a->vendor)));
        tds3_eui_fill(e->vendor, sizeof(e->vendor), wire, a->bssid, 0);
    }
    UNLOCK();
}

void tds3_model_add_ble(const nr_ble_t *b, uint8_t len)
{
    if (!s_bles || !b) {
        return;
    }
    LOCK();
    int i = find_ble(b->addr);
    if (i < 0) {
        if (s_nble >= TDS3_MODEL_BLES) {
            s_ble_full = true;
            UNLOCK();
            return;
        }
        i = s_nble++;
        memset(&s_bles[i], 0, sizeof(s_bles[i]));
        memcpy(s_bles[i].addr, b->addr, 6);
        s_bles[i].rssi = INT8_MIN;
    }

    tds3_ble_t *e = &s_bles[i];
    e->seen++;
    e->tx_power = b->tx_power;
    e->distance_dm = b->distance_dm;
    if (b->device_class) {
        e->device_class = b->device_class;
    }
    if (b->rssi > e->rssi) {
        e->rssi = b->rssi;
    }
    if (b->name_len && b->name_len > e->name_len) {
        e->name_len = b->name_len > 32 ? 32 : b->name_len;
        sanitize(e->name, sizeof(e->name), b->name, e->name_len);
    }

    if (HAS_FIELD(len, nr_ble_t, vendor)) {
        e->scored = true;
        e->threat_level = b->threat_level;
        e->identity_score = b->identity_score;
        e->identity_conf = b->identity_conf;
        e->vendor_conf = b->vendor_conf;
        e->class_source = b->class_source;
        e->ble_flags = b->ble_flags;
        e->rules = b->rules;
        e->eui_flags = b->eui_flags;
        e->company_id = b->company_id;
        e->adv_frames = b->adv_frames;
        e->itvl_mean_ms = b->itvl_mean_ms;
        e->rssi_min = b->rssi_min;
        e->rssi_max = b->rssi_max;

        char wire[sizeof(b->vendor) + 1];
        sanitize(wire, sizeof(wire), b->vendor,
                 strnlen(b->vendor, sizeof(b->vendor)));
        tds3_eui_fill(e->vendor, sizeof(e->vendor), wire, b->addr,
                      b->company_id);
    }
    UNLOCK();
}

static tds3_sniff_t s_sniff;

void tds3_model_set_sniff(const nr_sniff_t *r)
{
    if (!r) {
        return;
    }
    LOCK();
    s_sniff.seen = true;
    s_sniff.dwell_ms = r->dwell_ms;
    s_sniff.probe_total = r->probe_total;
    s_sniff.probe_directed = r->probe_directed;
    for (int i = 0; i < 8; i++) {
        s_sniff.probe_cat[i] = r->probe_cat[i];
    }
    s_sniff.seq_macs = r->seq_macs;
    s_sniff.seq_linked = r->seq_linked;
    s_sniff.seq_devices = r->seq_devices;
    s_sniff.ie_macs = r->ie_macs;
    s_sniff.ie_hashes = r->ie_hashes;
    s_sniff.ie_top_macs = r->ie_top_macs;
    s_sniff.ie_mismatched = r->ie_mismatched;
    s_sniff.anqp_queries = r->anqp_queries;
    s_sniff.anqp_macs = r->anqp_macs;
    s_sniff.anqp_universal = r->anqp_universal;
    UNLOCK();
}

void tds3_model_sniff(tds3_sniff_t *out)
{
    if (!out) {
        return;
    }
    LOCK();
    *out = s_sniff;
    UNLOCK();
}

void tds3_model_add_tracker(const nr_tracker_t *t)
{
    if (!t) {
        return;
    }
    LOCK();
    int i = -1;
    for (int k = 0; k < s_ntrk; k++) {
        if (memcmp(s_trk[k].addr, t->addr, 6) == 0) {
            i = k;
            break;
        }
    }
    if (i < 0) {
        if (s_ntrk >= TDS3_MODEL_TRACKERS) {
            UNLOCK();
            return;
        }
        i = s_ntrk++;
        memset(&s_trk[i], 0, sizeof(s_trk[i]));
        memcpy(s_trk[i].addr, t->addr, 6);
        s_trk[i].rssi = INT8_MIN;
    }

    tds3_tracker_t *e = &s_trk[i];
    e->kind = t->kind;
    e->apple_state = t->apple_state;
    e->distance_dm = t->distance_dm;
    e->seen += t->seen ? t->seen : 1;
    if (t->rssi > e->rssi) {
        e->rssi = t->rssi;
    }

    if (t->separated) {
        e->separated = 1;
    }
    sanitize(e->name, sizeof(e->name), t->name, strnlen(t->name, sizeof(t->name)));
    sanitize(e->evidence, sizeof(e->evidence), t->evidence,
             strnlen(t->evidence, sizeof(t->evidence)));
    UNLOCK();
}

void tds3_model_add_drone(const nr_drone_t *d)
{
    if (!d) {
        return;
    }
    LOCK();
    int i = -1;
    for (int k = 0; k < s_ndrn; k++) {
        if (memcmp(s_drn[k].addr, d->addr, 6) == 0) {
            i = k;
            break;
        }
    }
    if (i < 0) {
        if (s_ndrn >= TDS3_MODEL_DRONES) {
            UNLOCK();
            return;
        }
        i = s_ndrn++;
        memset(&s_drn[i], 0, sizeof(s_drn[i]));
        memcpy(s_drn[i].addr, d->addr, 6);
    }

    tds3_drone_t *e = &s_drn[i];
    e->rssi = d->rssi;
    e->ua_type = d->ua_type;
    e->id_type = d->id_type;
    e->bearer = d->bearer;

    e->msg_mask |= d->msg_mask;
    if (d->msg_mask & (1u << 1)) {
        e->lat_e7 = d->lat_e7;
        e->lon_e7 = d->lon_e7;
        e->alt_m = d->alt_m;
        e->speed = d->speed;
        e->track = d->track;
    }
    if (d->has_op_loc) {
        e->has_op_loc = 1;
        e->op_lat_e7 = d->op_lat_e7;
        e->op_lon_e7 = d->op_lon_e7;
    }
    if (d->uas_id[0]) {
        sanitize(e->uas_id, sizeof(e->uas_id), d->uas_id,
                 strnlen(d->uas_id, sizeof(d->uas_id)));
    }
    if (d->op_id[0]) {
        sanitize(e->op_id, sizeof(e->op_id), d->op_id,
                 strnlen(d->op_id, sizeof(d->op_id)));
    }
    UNLOCK();
}

static bool cluster_shares_member(const tds3_cluster_t *a, const nr_cluster_t *b)
{
    for (int i = 0; i < a->member_count && i < NR_CL_MEMBERS; i++) {
        for (int j = 0; j < b->member_count && j < NR_CL_MEMBERS; j++) {
            if (a->members[i].layer == b->members[j].layer &&
                memcmp(a->members[i].mac, b->members[j].mac, 6) == 0) {
                return true;
            }
        }
    }
    return false;
}

void tds3_model_add_cluster(const nr_cluster_t *c)
{
    if (!c || c->member_count < 2) {
        return;
    }
    LOCK();

    int slot = -1;
    for (int i = 0; i < s_ncl; i++) {
        if (cluster_shares_member(&s_cl[i], c)) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        if (s_ncl >= TDS3_MODEL_CLUSTERS) {
            UNLOCK();
            return;
        }
        slot = s_ncl++;
    }

    tds3_cluster_t *e = &s_cl[slot];
    memset(e, 0, sizeof(*e));
    e->kind = c->kind;
    e->confidence = c->confidence;
    e->total_members = c->total_members;
    e->evidence = c->evidence;
    e->evclass = c->evclass;
    e->merged = c->merged;

    const uint8_t n = c->member_count < NR_CL_MEMBERS ? c->member_count
                                                      : NR_CL_MEMBERS;
    memcpy(e->members, c->members, (size_t)n * sizeof(e->members[0]));
    e->member_count = n;
    UNLOCK();
}

int tds3_model_copy_clusters(tds3_cluster_t *out, int max)
{
    if (!out || max <= 0) {
        return 0;
    }
    LOCK();
    const int n = s_ncl < max ? s_ncl : max;
    memcpy(out, s_cl, (size_t)n * sizeof(*out));
    UNLOCK();
    return n;
}

int tds3_model_cluster_count(void)
{
    return s_ncl;
}

int tds3_model_cluster_of(const uint8_t mac[6])
{
    if (!mac) {
        return -1;
    }
    LOCK();
    int found = -1;
    for (int i = 0; i < s_ncl && found < 0; i++) {
        for (int m = 0; m < s_cl[i].member_count; m++) {
            if (memcmp(s_cl[i].members[m].mac, mac, 6) == 0) {
                found = i;
                break;
            }
        }
    }
    UNLOCK();
    return found;
}

void tds3_model_rekey_tracker(const uint8_t old_addr[6], const uint8_t new_addr[6])
{
    LOCK();
    int o = -1, n = -1;
    for (int k = 0; k < s_ntrk; k++) {
        if (memcmp(s_trk[k].addr, old_addr, 6) == 0) {
            o = k;
        } else if (memcmp(s_trk[k].addr, new_addr, 6) == 0) {
            n = k;
        }
    }
    if (o >= 0) {
        tds3_tracker_t *e = &s_trk[o];
        memcpy(e->addr, new_addr, 6);
        if (n >= 0) {
            const tds3_tracker_t *x = &s_trk[n];
            e->seen += x->seen;
            if (x->rssi > e->rssi) {
                e->rssi = x->rssi;
            }
            if (x->separated) {
                e->separated = 1;
            }
            e->apple_state = x->apple_state;
            s_trk[n] = s_trk[--s_ntrk];
        }
    }
    UNLOCK();
}

int tds3_model_copy_trackers(tds3_tracker_t *out, int max)
{
    if (!out || max <= 0) {
        return 0;
    }
    LOCK();
    const int n = s_ntrk < max ? s_ntrk : max;
    memcpy(out, s_trk, (size_t)n * sizeof(*out));
    UNLOCK();
    return n;
}

int tds3_model_copy_drones(tds3_drone_t *out, int max)
{
    if (!out || max <= 0) {
        return 0;
    }
    LOCK();
    const int n = s_ndrn < max ? s_ndrn : max;
    memcpy(out, s_drn, (size_t)n * sizeof(*out));
    UNLOCK();
    return n;
}

int tds3_model_tracker_count(void)
{
    LOCK();
    const int n = s_ntrk;
    UNLOCK();
    return n;
}

int tds3_model_drone_count(void)
{
    LOCK();
    const int n = s_ndrn;
    UNLOCK();
    return n;
}

void tds3_model_threat_tally(uint16_t *flagged, uint8_t *worst)
{
    uint16_t f = 0;
    uint8_t w = 0;

    LOCK();
    for (int i = 0; i < s_nap; i++) {
        if (!s_aps[i].scored || !s_aps[i].threat_level) {
            continue;
        }
        f++;
        if (s_aps[i].threat_level > w) {
            w = s_aps[i].threat_level;
        }
    }
    for (int i = 0; i < s_nble; i++) {
        if (!s_bles[i].scored || !s_bles[i].threat_level) {
            continue;
        }
        f++;
        if (s_bles[i].threat_level > w) {
            w = s_bles[i].threat_level;
        }
    }
    UNLOCK();

    if (flagged) {
        *flagged = f;
    }
    if (worst) {
        *worst = w;
    }
}

void tds3_model_add_session(const nr_session_t *s)
{
    if (!s) {
        return;
    }
    LOCK();

    const int last = (s_nhist == 0) ? -1 : (s_nhist - 1) % TDS3_MODEL_HIST;
    if (last >= 0 && s_hist[last].seq == s->seq) {
        s_hist[last].wifi = s->wifi_count;
        s_hist[last].ble = s->ble_count;
        s_hist[last].uptime_s = s->uptime_s;
        UNLOCK();
        return;
    }
    tds3_session_t *e = &s_hist[s_nhist % TDS3_MODEL_HIST];
    e->seq = s->seq;
    e->wifi = s->wifi_count;
    e->ble = s->ble_count;
    e->uptime_s = s->uptime_s;
    s_nhist++;
    UNLOCK();
}

void tds3_model_reset(void)
{
    LOCK();
    s_nap = s_nble = s_nhist = 0;
    s_ntrk = s_ndrn = s_ncl = 0;
    s_ap_full = s_ble_full = false;
    UNLOCK();
}

void tds3_model_counts(tds3_counts_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->strongest_ap = INT8_MIN;
    out->strongest_ble = INT8_MIN;
    if (!s_aps) {
        return;
    }

    LOCK();
    bool chan_seen[64] = {0};
    for (int i = 0; i < s_nap; i++) {
        out->aps++;
        if (s_aps[i].band_5g) {
            out->ap_5++;
        } else {
            out->ap_24++;
        }
        if (s_aps[i].rssi > out->strongest_ap) {
            out->strongest_ap = s_aps[i].rssi;
        }
        const uint8_t c = s_aps[i].channel;
        if (c < 64 && !chan_seen[c]) {
            chan_seen[c] = true;
            out->channels_used++;
        }
    }
    for (int i = 0; i < s_nble; i++) {
        out->bles++;
        if (s_bles[i].name_len) {
            out->ble_named++;
        }
        if (s_bles[i].rssi > out->strongest_ble) {
            out->strongest_ble = s_bles[i].rssi;
        }
    }

    for (int i = 0; i < s_nap; i++) {
        if (s_aps[i].scored && s_aps[i].threat_level) {
            out->flagged++;
            if (s_aps[i].threat_level > out->worst_threat) {
                out->worst_threat = s_aps[i].threat_level;
            }
        }
    }
    for (int i = 0; i < s_nble; i++) {
        if (s_bles[i].scored && s_bles[i].threat_level) {
            out->flagged++;
            if (s_bles[i].threat_level > out->worst_threat) {
                out->worst_threat = s_bles[i].threat_level;
            }
        }
    }

    out->trackers = s_ntrk;
    for (int i = 0; i < s_ntrk; i++) {
        if (s_trk[i].separated) {
            out->trackers_separated++;
        }
    }
    out->drones = s_ndrn;
    out->sessions = s_nhist;
    out->ap_full = s_ap_full;
    out->ble_full = s_ble_full;
    UNLOCK();
}

void tds3_model_chan24(uint16_t out[15])
{
    memset(out, 0, sizeof(uint16_t) * 15);
    if (!s_aps) {
        return;
    }
    LOCK();
    for (int i = 0; i < s_nap; i++) {
        if (!s_aps[i].band_5g && s_aps[i].channel >= 1 && s_aps[i].channel <= 14) {
            out[s_aps[i].channel]++;
        }
    }
    UNLOCK();
}

int tds3_model_chan5(uint8_t chan[], uint16_t count[], int max)
{
    if (!s_aps || max <= 0) {
        return 0;
    }
    int n = 0;
    LOCK();
    for (int i = 0; i < s_nap; i++) {
        if (!s_aps[i].band_5g) {
            continue;
        }
        const uint8_t c = s_aps[i].channel;
        int j = 0;
        for (; j < n; j++) {
            if (chan[j] == c) {
                count[j]++;
                break;
            }
        }
        if (j == n && n < max) {
            chan[n] = c;
            count[n] = 1;
            n++;
        }
    }

    for (int i = 1; i < n; i++) {
        for (int j = i; j > 0 && chan[j] < chan[j - 1]; j--) {
            const uint8_t tc = chan[j]; chan[j] = chan[j - 1]; chan[j - 1] = tc;
            const uint16_t tn = count[j]; count[j] = count[j - 1]; count[j - 1] = tn;
        }
    }
    UNLOCK();
    return n;
}

int tds3_model_top_aps(tds3_ap_t *out, int max)
{
    if (!s_aps || max <= 0) {
        return 0;
    }
    int n = 0;
    LOCK();

    for (int i = 0; i < s_nap; i++) {
        if (n < max) {
            out[n++] = s_aps[i];
        } else {
            int worst = 0;
            for (int j = 1; j < n; j++) {
                if (out[j].rssi < out[worst].rssi) {
                    worst = j;
                }
            }
            if (s_aps[i].rssi > out[worst].rssi) {
                out[worst] = s_aps[i];
            }
        }
    }
    UNLOCK();
    for (int i = 1; i < n; i++) {
        for (int j = i; j > 0 && out[j].rssi > out[j - 1].rssi; j--) {
            const tds3_ap_t t = out[j]; out[j] = out[j - 1]; out[j - 1] = t;
        }
    }
    return n;
}

int tds3_model_top_bles(tds3_ble_t *out, int max)
{
    if (!s_bles || max <= 0) {
        return 0;
    }
    int n = 0;
    LOCK();
    for (int i = 0; i < s_nble; i++) {
        if (n < max) {
            out[n++] = s_bles[i];
        } else {
            int worst = 0;
            for (int j = 1; j < n; j++) {
                if (out[j].rssi < out[worst].rssi) {
                    worst = j;
                }
            }
            if (s_bles[i].rssi > out[worst].rssi) {
                out[worst] = s_bles[i];
            }
        }
    }
    UNLOCK();
    for (int i = 1; i < n; i++) {
        for (int j = i; j > 0 && out[j].rssi > out[j - 1].rssi; j--) {
            const tds3_ble_t t = out[j]; out[j] = out[j - 1]; out[j - 1] = t;
        }
    }
    return n;
}

int tds3_model_copy_aps(tds3_ap_t *out, int max)
{
    if (!s_aps || max <= 0) {
        return 0;
    }
    LOCK();
    const int n = s_nap < max ? s_nap : max;
    memcpy(out, s_aps, (size_t)n * sizeof(*out));
    UNLOCK();
    return n;
}

int tds3_model_copy_bles(tds3_ble_t *out, int max)
{
    if (!s_bles || max <= 0) {
        return 0;
    }
    LOCK();
    const int n = s_nble < max ? s_nble : max;
    memcpy(out, s_bles, (size_t)n * sizeof(*out));
    UNLOCK();
    return n;
}

void tds3_model_class_mix(uint16_t out[TDS3_MODEL_CLASSES])
{
    memset(out, 0, sizeof(uint16_t) * TDS3_MODEL_CLASSES);
    if (!s_bles) {
        return;
    }
    LOCK();
    for (int i = 0; i < s_nble; i++) {
        out[s_bles[i].device_class % TDS3_MODEL_CLASSES]++;
    }
    UNLOCK();
}

int tds3_model_history(tds3_session_t *out, int max)
{
    if (max <= 0) {
        return 0;
    }
    LOCK();
    const int have = s_nhist < TDS3_MODEL_HIST ? s_nhist : TDS3_MODEL_HIST;
    const int take = have < max ? have : max;
    const int first = s_nhist - take;
    for (int i = 0; i < take; i++) {
        out[i] = s_hist[(first + i) % TDS3_MODEL_HIST];
    }
    UNLOCK();
    return take;
}
