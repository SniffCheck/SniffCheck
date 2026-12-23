
#include "session_replay.h"
#include "esp_attr.h"
#include "sd_store.h"
#include "capture_writer.h"
#include "ble_advise.h"
#include "eui_db.h"

#include "esp_log.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "sc_replay";

static EXT_RAM_BSS_ATTR char s_line[4096];

static const char *field(const char *json, const char *key)
{
    char pat[40];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (n <= 0 || n >= (int)sizeof(pat)) return NULL;
    const char *p = strstr(json, pat);
    return p ? p + n : NULL;
}

static long js_int(const char *json, const char *key, long def)
{
    const char *p = field(json, key);
    if (!p) return def;
    while (*p == ' ') p++;

    int sign = 1;
    if (*p == '-') { sign = -1; p++; }
    if (*p < '0' || *p > '9') return def;

    long v = 0;
    while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
    return sign * v;
}

static bool js_bool(const char *json, const char *key, bool def)
{
    const char *p = field(json, key);
    if (!p) return def;
    while (*p == ' ') p++;
    if (strncmp(p, "true", 4) == 0)  return true;
    if (strncmp(p, "false", 5) == 0) return false;
    return def;
}

static void js_str(const char *json, const char *key, char *out, size_t outsz)
{
    out[0] = '\0';
    const char *p = field(json, key);
    if (!p) return;
    while (*p == ' ') p++;
    if (*p != '"') return;
    p++;

    size_t i = 0;
    while (*p && *p != '"' && i + 1 < outsz) {

        if (*p == '\\' && (p[1] == '"' || p[1] == '\\')) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
}

static bool js_mac(const char *json, const char *key, uint8_t out[6])
{
    char buf[24];
    js_str(json, key, buf, sizeof(buf));
    if (!buf[0]) return false;

    unsigned m[6];
    if (sscanf(buf, "%2x:%2x:%2x:%2x:%2x:%2x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)m[i];
    return true;
}

static wifi_auth_mode_t auth_from(const char *s)
{
    if (strcmp(s, "open") == 0) return WIFI_AUTH_OPEN;
    if (strcmp(s, "wep")  == 0) return WIFI_AUTH_WEP;
    return WIFI_AUTH_WPA2_PSK;
}

static int find_ap(const ap_score_t *scores, uint16_t n, const uint8_t mac[6])
{
    for (uint16_t i = 0; i < n; i++)
        if (memcmp(scores[i].bssid, mac, 6) == 0) return (int)i;
    return -1;
}

static int find_ble(const ble_results_t *b, const uint8_t mac[6])
{
    for (uint16_t i = 0; i < b->count; i++)
        if (memcmp(b->devices[i].addr, mac, 6) == 0) return (int)i;
    return -1;
}

static void load_wifi(const char *j, ap_score_t *scores, uint16_t max,
                      uint16_t *n, replay_stats_t *st)
{
    uint8_t mac[6];
    if (!js_mac(j, "bssid", mac)) return;

    int at = find_ap(scores, *n, mac);
    if (at < 0) {
        if (*n >= max) { st->wifi_full = true; return; }
        at = (*n)++;
        memset(&scores[at], 0, sizeof(scores[at]));
        memcpy(scores[at].bssid, mac, 6);
    }

    ap_score_t *a = &scores[at];

    js_str(j, "ssid",   a->ssid,   sizeof(a->ssid));
    js_str(j, "vendor", a->vendor, sizeof(a->vendor));

    a->channel      = (uint8_t)js_int(j, "channel", 0);
    a->band_5g      = js_bool(j, "band_5g", false);
    a->rssi         = (int8_t)js_int(j, "rssi", -127);
    a->has_wps      = js_bool(j, "has_wps", false);
    a->has_rsn      = js_bool(j, "has_rsn", false);
    a->threat_level = (uint8_t)js_int(j, "threat_level", 0);
    a->device_class = (uint8_t)js_int(j, "device_class", 0);
    a->eui_flags    = (uint16_t)js_int(j, "eui_flags", 0);

    char auth[24];
    js_str(j, "auth", auth, sizeof(auth));
    a->auth = auth_from(auth);

    char twin[24];
    js_str(j, "twin_class", twin, sizeof(twin));
    a->twin_detected = (twin[0] && strcmp(twin, "none") != 0);
}

static void load_ble(const char *j, ble_results_t *b, replay_stats_t *st)
{
    uint8_t mac[6];
    if (!js_mac(j, "addr", mac)) return;

    int at = find_ble(b, mac);
    if (at < 0) {
        if (b->count >= SC_BLE_MAX_DEVICES) { st->ble_full = true; return; }
        at = b->count++;
        memset(&b->devices[at], 0, sizeof(b->devices[at]));
        memcpy(b->devices[at].addr, mac, 6);
    }

    ble_device_t *d = &b->devices[at];

    js_str(j, "name",   d->name,   sizeof(d->name));
    js_str(j, "vendor", d->vendor, sizeof(d->vendor));

    d->rssi         = (int8_t)js_int(j, "rssi", -127);
    d->adv_frames   = (uint16_t)js_int(j, "frames", 0);
    d->threat_level = (uint8_t)js_int(j, "threat_level", 0);
    d->device_class = (uint8_t)js_int(j, "device_class", 0);

    d->class_source = (uint8_t)js_int(j, "class_source", 0);
}

#define REPLAY_MAX_SIDE 24

typedef struct {
    uint8_t addr[6];
    char    kind[20];
    bool    separated;
} trk_note_t;

static EXT_RAM_BSS_ATTR trk_note_t s_trk[REPLAY_MAX_SIDE];
static uint8_t    s_trk_n;

typedef struct {
    uint8_t     addr[6];
    drone_rid_t rid;
} drn_note_t;

static EXT_RAM_BSS_ATTR drn_note_t s_drn[REPLAY_MAX_SIDE];
static uint8_t    s_drn_n;

static void note_tracker(const char *j)
{
    if (s_trk_n >= REPLAY_MAX_SIDE) return;
    trk_note_t *t = &s_trk[s_trk_n];
    if (!js_mac(j, "addr", t->addr)) return;
    js_str(j, "tracker_kind", t->kind, sizeof(t->kind));
    if (!t->kind[0]) return;
    t->separated = js_bool(j, "find_my_separated", false);
    s_trk_n++;
}

static void note_drone(const char *j)
{
    if (s_drn_n >= REPLAY_MAX_SIDE) return;
    drn_note_t *n = &s_drn[s_drn_n];
    memset(n, 0, sizeof(*n));
    if (!js_mac(j, "addr", n->addr)) return;

    js_str(j, "id", n->rid.id, sizeof(n->rid.id));
    if (!n->rid.id[0]) return;

    n->rid.ua_type = (uint8_t)js_int(j, "ua_type", 0);
    n->rid.id_type = (uint8_t)js_int(j, "id_type", 0);
    n->rid.bearer  = (uint8_t)js_int(j, "bearer", 0);
    js_str(j, "operator_id", n->rid.op_id,   sizeof(n->rid.op_id));
    js_str(j, "self_id",     n->rid.self_id, sizeof(n->rid.self_id));
    js_str(j, "mfr_code",    n->rid.mfr_code, sizeof(n->rid.mfr_code));

    long sep = js_int(j, "op_separation_m", -1);
    if (sep >= 0) {
        n->rid.has_op_loc = true;
        n->rid.op_lat = (int32_t)js_int(j, "lat_e7", 0);
        n->rid.op_lon = (int32_t)js_int(j, "lon_e7", 0);
    }
    s_drn_n++;
}

static ble_device_t *attach(ble_results_t *b, const uint8_t mac[6],
                            replay_stats_t *st)
{
    int at = find_ble(b, mac);
    if (at < 0) {
        if (b->count >= SC_BLE_MAX_DEVICES) { st->ble_full = true; return NULL; }
        at = b->count++;
        memset(&b->devices[at], 0, sizeof(b->devices[at]));
        memcpy(b->devices[at].addr, mac, 6);
    }
    return &b->devices[at];
}

static void apply_trackers(ble_results_t *b, replay_stats_t *st)
{
    for (uint8_t i = 0; i < s_trk_n; i++) {
        ble_device_t *d = attach(b, s_trk[i].addr, st);
        if (!d) continue;

        if (strncmp(s_trk[i].kind, "find_my", 7) == 0) {
            d->is_airtag         = true;
            d->find_my_separated = s_trk[i].separated;
        } else if (strcmp(s_trk[i].kind, "tile") == 0) {
            if (d->num_uuids16 == 0) {
                d->uuids16[0]  = 0xFEED;
                d->num_uuids16 = 1;
            }
        }

        if (capture_tracker_kind(d) == NULL) {
            d->class_source = BLE_CLASS_SRC_MAC_OUI;
            d->device_class = EUI_CLASS_TRACKER;
        }
    }
}

static void apply_drones(ble_results_t *b, replay_stats_t *st)
{
    for (uint8_t i = 0; i < s_drn_n; i++) {
        ble_device_t *d = attach(b, s_drn[i].addr, st);
        if (d) d->drone = s_drn[i].rid;
    }
}

esp_err_t session_replay_load(const char *id,
                              ap_score_t *scores, uint16_t max_scores,
                              uint16_t *n_scores,
                              ble_results_t *ble,
                              replay_stats_t *st)
{
    if (!id || !scores || !n_scores || !ble || !st) return ESP_ERR_INVALID_ARG;

    memset(st, 0, sizeof(*st));
    *n_scores  = 0;
    ble->count = 0;

    void *h = sd_store_reader_open(id);
    if (!h) {
        ESP_LOGW(TAG, "replay: cannot open '%s'", id);
        return ESP_ERR_NOT_FOUND;
    }

    long last_scan = -1;
    s_trk_n = 0;
    s_drn_n = 0;

    for (;;) {
        size_t len = sd_store_reader_next(h, s_line, sizeof(s_line));
        if (len == 0) break;
        st->records++;

        long si = js_int(s_line, "scan_index", -1);
        if (si >= 0 && si != last_scan) { st->scans++; last_scan = si; }

        const char *t = field(s_line, "type");
        if (!t) continue;
        while (*t == ' ') t++;

        if (strncmp(t, "\"wifi_ap\"", 9) == 0)
            load_wifi(s_line, scores, max_scores, n_scores, st);
        else if (strncmp(t, "\"ble_device\"", 12) == 0)
            load_ble(s_line, ble, st);
        else if (strncmp(t, "\"tracker\"", 9) == 0)
            note_tracker(s_line);
        else if (strncmp(t, "\"drone_rid\"", 11) == 0)
            note_drone(s_line);
    }

    sd_store_reader_close(h);

    apply_trackers(ble, st);
    apply_drones(ble, st);

    st->wifi = *n_scores;
    st->ble  = ble->count;

    ESP_LOGI(TAG, "replay '%s': %lu records, %u scans -> %u wifi%s, %u ble%s, "
                  "%u tracker, %u drone",
             id, (unsigned long)st->records, (unsigned)st->scans,
             (unsigned)st->wifi, st->wifi_full ? " (capped)" : "",
             (unsigned)st->ble,  st->ble_full  ? " (capped)" : "",
             (unsigned)s_trk_n, (unsigned)s_drn_n);
    return ESP_OK;
}
