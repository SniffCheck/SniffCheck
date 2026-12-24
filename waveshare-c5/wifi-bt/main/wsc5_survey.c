#include "wsc5_survey.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "capture_ring.h"
#include "env_learn.h"
#include "esp_timer.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"
#include "sc_nvs.h"
#include "sc_plat.h"
#include "sc_plat_results.h"

static const char *TAG = "survey";

#define NS       "survey"
#define K_LAST   "last"
#define MAX_APS  48
#define ROWS_MAX 48
#define ROW_LEN  34
#define BUSY_PCT 15
#define PEAK_OVER_DB 20

typedef struct {
    uint8_t   ver, has_z, has_sdr, _pad;
    uint16_t  wifi24, wifi5, ble, ap_n;
    uint16_t  mesh_nodes, mesh_unprov, mesh_proxy, _p2;
    char      env[24];
    struct { uint8_t ch, band5; int8_t rssi, _p; } ap[MAX_APS];
    scr_154_t z;
    scr_sdr_t sdr;
} survey_t;

static EXT_RAM_BSS_ATTR survey_t s_sv;
static bool s_loaded, s_have;
static int  s_stage = -1;
static bool s_merged;
static uint16_t s_mesh[3];

void wsc5_survey_ble_mesh(unsigned nodes, unsigned unprov, unsigned proxy)
{
    s_mesh[0] = (uint16_t)nodes; s_mesh[1] = (uint16_t)unprov; s_mesh[2] = (uint16_t)proxy;
}
static unsigned s_emitted;

bool wsc5_survey_start_sel(uint8_t action, bool sdr, bool zigbee)
{

    const char *stages[3]; int n = 0;
    if (sdr)    stages[n++] = "sdr";
    if (zigbee) stages[n++] = "ieee154";
    if (n == 0) return false;
    stages[n++] = "sniffcheck";
    env_status_t st; env_learn_status(&st);
    if (sc_plat_survey_start_act(stages, n, st.cur >= 0 ? st.label : "", action) != ESP_OK) return false;
    ESP_LOGW(TAG, "survey (action %u): %s%s-> SniffCheck", action, sdr ? "SDR " : "", zigbee ? "802.15.4 " : "");
    sc_plat_switch_to(stages[0]);
    sc_plat_survey_close();
    return false;
}

bool wsc5_survey_start_act(uint8_t action) { return wsc5_survey_start_sel(action, true, true); }

bool wsc5_survey_start(void) { return wsc5_survey_start_act(SC_SURVEY_ACT_REPORT); }

static int s_action = -1;

static bool reset_continues_survey(void)
{
    switch (esp_reset_reason()) {
    case ESP_RST_SW: case ESP_RST_PANIC: case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT: case ESP_RST_WDT:
        return true;
    default:
        return false;
    }
}

int wsc5_survey_boot_check(void)
{
    sc_plat_init();
    sc_survey_t s;
    s_action = -1;
    if (!sc_plat_survey_get(&s)) return -1;
    bool mine = s.cur < s.n && strcmp(s.stage[s.cur], "sniffcheck") == 0;
    if (!mine || !reset_continues_survey()) {
        ESP_LOGW(TAG, "survey %08lx at stage %u (%s): %s, dropped", (unsigned long)s.id, s.cur,
                 s.cur < s.n ? s.stage[s.cur] : "end", mine ? "cold reset" : "not this app's turn");
        sc_plat_survey_close();
        return -1;
    }
    s_action = s.action;
    return s_action;
}

int wsc5_survey_action(void) { return s_action; }

bool wsc5_survey_final_stage(void)
{
    sc_plat_init();
    s_stage = sc_plat_survey_begin("sniffcheck");
    if (s_stage >= 0) ESP_LOGW(TAG, "this boot is the survey's last stage (action %d): scanning, then merging", s_action);
    return s_stage >= 0;
}

bool wsc5_survey_open(void) { return s_stage >= 0; }

static void load(void)
{
    if (s_loaded) return;
    s_loaded = true;
    nvs_handle_t h;
    if (sc_nvs_open(NS, NVS_READONLY, &h) != ESP_OK) return;
    size_t len = sizeof(s_sv);
    s_have = nvs_get_blob(h, K_LAST, &s_sv, &len) == ESP_OK && len == sizeof(s_sv) && s_sv.ver == 2;
    nvs_close(h);
}

static void save(void)
{
    nvs_handle_t h;
    if (sc_nvs_open(NS, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_set_blob(h, K_LAST, &s_sv, sizeof(s_sv)) == ESP_OK) nvs_commit(h);
    nvs_close(h);
}

static void build_rows(void);
static void emit_records(uint16_t scan);

void wsc5_survey_scan_done(const scan_results_t *wifi, unsigned ble_devices, uint16_t scan_index)
{
    if (s_stage < 0) return;
    sc_survey_t plan;
    bool have_plan = sc_plat_survey_get(&plan);

    memset(&s_sv, 0, sizeof(s_sv));
    s_sv.ver = 2;
    s_sv.mesh_nodes = s_mesh[0]; s_sv.mesh_unprov = s_mesh[1]; s_sv.mesh_proxy = s_mesh[2];
    snprintf(s_sv.env, sizeof(s_sv.env), "%s", have_plan ? plan.env : "");
    env_status_t st; env_learn_status(&st);
    if (st.cur >= 0 && st.label[0]) snprintf(s_sv.env, sizeof(s_sv.env), "%s", st.label);

    s_sv.ble = (uint16_t)ble_devices;
    for (unsigned i = 0; wifi && i < wifi->count; i++) {
        const ap_record_t *a = &wifi->entries[i];
        if (a->band_5g) s_sv.wifi5++; else s_sv.wifi24++;
        if (s_sv.ap_n < MAX_APS) {
            s_sv.ap[s_sv.ap_n].ch = a->channel; s_sv.ap[s_sv.ap_n].band5 = a->band_5g;
            s_sv.ap[s_sv.ap_n].rssi = a->rssi; s_sv.ap_n++;
        }
    }

    static uint8_t buf[SC_SURVEY_RES_MAX];
    for (int i = 0; i < s_stage; i++) {
        size_t len = sizeof(buf);
        if (sc_plat_survey_result(i, buf, &len) != ESP_OK || len < 2) {
            ESP_LOGW(TAG, "stage %d (%s): no result%s", i, have_plan ? plan.stage[i] : "?",
                     have_plan && plan.skipped[i] ? " (skipped after failing)" : "");
            continue;
        }
        if (buf[0] == SCR_IEEE154 && buf[1] == 1 && len == sizeof(scr_154_t)) { memcpy(&s_sv.z, buf, len); s_sv.has_z = 1; }
        else if (buf[0] == SCR_SDR && buf[1] == 1 && len == sizeof(scr_sdr_t)) { memcpy(&s_sv.sdr, buf, len); s_sv.has_sdr = 1; }
        else ESP_LOGW(TAG, "stage %d: unknown result kind %u v%u", i, buf[0], buf[1]);
    }

    save();
    sc_plat_survey_close();
    s_stage = -1;
    s_loaded = s_have = true;
    s_merged = true;
    build_rows();
    emit_records(scan_index);
    ESP_LOGI(TAG, "%u survey records into the capture stream (scan %u)", s_emitted, scan_index);
    ESP_LOGW(TAG, "survey merged: wifi %u+%u ble %u, 15.4 %s (%u nets), sdr %s",
             s_sv.wifi24, s_sv.wifi5, s_sv.ble, s_sv.has_z ? "yes" : "no", s_sv.z.nnet,
             s_sv.has_sdr ? "yes" : "no");
    for (unsigned i = 0; i < wsc5_survey_rows(); i++) { uint16_t h; ESP_LOGI(TAG, "| %s", wsc5_survey_row(i, &h)); }
}

bool wsc5_survey_take_merged(void) { bool m = s_merged; s_merged = false; return m; }

static EXT_RAM_BSS_ATTR char s_row[ROWS_MAX][ROW_LEN];
static uint8_t  s_hint[ROWS_MAX];
static unsigned s_nrows;
static bool     s_built;
static unsigned s_sec[WSC5_SV_SECTIONS + 1];

static void row(uint8_t hint, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void row(uint8_t hint, const char *fmt, ...)
{
    if (s_nrows >= ROWS_MAX) return;
    va_list ap; va_start(ap, fmt);
    vsnprintf(s_row[s_nrows], ROW_LEN, fmt, ap);
    va_end(ap);
    s_hint[s_nrows++] = hint;
}

static void explain(unsigned lo, unsigned hi, char *out, size_t n)
{
    out[0] = 0;
    size_t used = 0; unsigned shown = 0;
#define ADD(...) do { if (shown < 4) { used += (size_t)snprintf(out + used, n > used ? n - used : 0, __VA_ARGS__); shown++; } } while (0)
    bool seen_ch[200] = { 0 };
    for (unsigned i = 0; i < s_sv.ap_n; i++) {
        unsigned c = s_sv.ap[i].ch, f = s_sv.ap[i].band5 ? 5000 + 5 * c : (c == 14 ? 2484 : 2407 + 5 * c);
        if (c >= 200 || seen_ch[c]) continue;
        if (f + 10 >= lo && f <= hi + 10) { seen_ch[c] = true; ADD("%sWiFi%u", shown ? "," : "", c); }
    }
    static const unsigned ble_adv[] = { 2402, 2426, 2480 };
    if (s_sv.ble)
        for (unsigned k = 0; k < 3; k++)
            if (ble_adv[k] + 1 >= lo && ble_adv[k] <= hi + 1) { ADD("%sBLE", shown ? "," : ""); break; }
    if (s_sv.has_z)
        for (unsigned k = 0; k < s_sv.z.nnet; k++) {
            unsigned f = 2405 + 5 * (s_sv.z.net[k].channel - 11);
            if (f + 1 >= lo && f <= hi + 1) { ADD("%s15.4ch%u", shown ? "," : "", s_sv.z.net[k].channel); break; }
        }
#undef ADD
}

static void maybe_wide(unsigned lo, unsigned hi, char *out, size_t n)
{
    static const uint16_t blk80[] = { 5170, 5250, 5490, 5570, 5650, 5735 };
    out[0] = 0;
    size_t used = 0; unsigned shown = 0;
    bool seen_ch[200] = { 0 };
    for (unsigned i = 0; i < s_sv.ap_n && shown < 3; i++) {
        unsigned c = s_sv.ap[i].ch;
        if (c >= 200 || seen_ch[c]) continue;
        bool hit = false;
        if (s_sv.ap[i].band5) {
            unsigned f = 5000 + 5 * c;
            for (unsigned b = 0; b < sizeof(blk80) / sizeof(blk80[0]); b++)
                if (f >= blk80[b] && f < blk80[b] + 80u && hi >= blk80[b] && lo < blk80[b] + 80u) hit = true;
        } else {
            unsigned f = c == 14 ? 2484 : 2407 + 5 * c;
            hit = f + 30 >= lo && f <= hi + 30;
        }
        if (hit) { seen_ch[c] = true; used += (size_t)snprintf(out + used, n > used ? n - used : 0, "%sWiFi%u", shown++ ? "," : "", c); }
    }
}

typedef struct { uint16_t lo, hi; uint8_t busy; int8_t peak; char why[40], maybe[32]; } region_t;
#define REGIONS_MAX 16

static unsigned find_regions(unsigned f0, unsigned res, unsigned n, const int8_t *peak,
                             const uint8_t *busy, int floor_db, bool skip_2400, region_t *out)
{
#define OCC(j) (busy[j] >= BUSY_PCT || peak[j] >= floor_db + PEAK_OVER_DB)
    unsigned i = 0, k = 0;
    while (i < n && k < REGIONS_MAX) {
        unsigned f = f0 + i * res;
        if (!OCC(i) || (skip_2400 && f == 2400)) { i++; continue; }
        unsigned a = i, b = i, maxb = busy[i]; int maxp = peak[i];
        while (b + 1 < n && (OCC(b + 1) || (b + 2 < n && OCC(b + 2)))) {
            b++;
            if (busy[b] > maxb) maxb = busy[b];
            if (peak[b] > maxp) maxp = peak[b];
        }
        region_t *r = &out[k++];
        r->lo = (uint16_t)(f0 + a * res); r->hi = (uint16_t)(f0 + b * res);
        r->busy = (uint8_t)maxb; r->peak = (int8_t)maxp;
        explain(r->lo, r->hi, r->why, sizeof(r->why));
        if (!r->why[0]) maybe_wide(r->lo, r->hi, r->maybe, sizeof(r->maybe));
        else r->maybe[0] = 0;
        i = b + 1;
    }
    return k;
#undef OCC
}

static void regions(unsigned f0, unsigned res, unsigned n, const int8_t *peak, const uint8_t *busy, int floor_db, bool skip_2400)
{
    static region_t rg[REGIONS_MAX];
    unsigned k = find_regions(f0, res, n, peak, busy, floor_db, skip_2400, rg);
    for (unsigned j = 0; j < k; j++) {
        row(0, "%u-%u %u%% %ddB", rg[j].lo, rg[j].hi, rg[j].busy, rg[j].peak);
        if (rg[j].why[0]) row(1, "  = %s", rg[j].why);
        else if (rg[j].maybe[0]) row(1, "  ~ wide %s?", rg[j].maybe);
        else row(3, "  = no source heard");
    }
    if (!k) row(1, "  nothing over the floor");
}

static EXT_RAM_BSS_ATTR char s_line[3072];

static void put(int n)
{
    if (n > 0 && n < (int)sizeof(s_line)) {
        capture_ring_write(s_line, (size_t)n);
        s_emitted++;
        printf("SVREC %s\n", s_line);
    }
    else ESP_LOGW(TAG, "record too long (%d), dropped", n);
}

static const char *kind_str(uint8_t k) { return k == 1 ? "zigbee" : k == 2 ? "thread" : "unknown"; }

static void json_str(char *dst, size_t n, const char *s)
{
    size_t j = 0;
    for (; *s && j + 7 < n; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { dst[j++] = '\\'; dst[j++] = (char)c; }
        else if (c < 0x20 || c > 0x7e) j += (size_t)snprintf(dst + j, n - j, "\\u%04x", c);
        else dst[j++] = (char)c;
    }
    dst[j] = 0;
}

#define ROOM(k) ((k) < (int)sizeof(s_line) ? sizeof(s_line) - (size_t)(k) : 0)

static void emit_spectrum(uint16_t scan, const char *band, unsigned f0, unsigned res, unsigned n,
                          const int8_t *peak, const uint8_t *busy, int floor_db)
{
    int k = snprintf(s_line, sizeof(s_line),
        "{\"type\":\"rf_spectrum\",\"ts_us\":%lld,\"scan_index\":%u,\"band\":\"%s\","
        "\"f0_mhz\":%u,\"step_mhz\":%u,\"floor_db\":%d,\"busy_threshold_pct\":%u,\"peak_over_floor_db\":%u,\"peak_db\":[",
        (long long)esp_timer_get_time(), scan, band, f0, res, floor_db, BUSY_PCT, PEAK_OVER_DB);
    for (unsigned i = 0; i < n; i++) k += snprintf(s_line + k, ROOM(k), "%s%d", i ? "," : "", peak[i]);
    k += snprintf(s_line + k, ROOM(k), "],\"busy_pct\":[");
    for (unsigned i = 0; i < n; i++) k += snprintf(s_line + k, ROOM(k), "%s%u", i ? "," : "", busy[i]);
    k += snprintf(s_line + k, ROOM(k), "]}");
    put(k);
}

static void emit_regions(uint16_t scan, const char *band, unsigned f0, unsigned res, unsigned n,
                         const int8_t *peak, const uint8_t *busy, int floor_db, bool skip_2400)
{
    static region_t rg[REGIONS_MAX];
    unsigned m = find_regions(f0, res, n, peak, busy, floor_db, skip_2400, rg);
    for (unsigned j = 0; j < m; j++)
        put(snprintf(s_line, sizeof(s_line),
            "{\"type\":\"rf_region\",\"ts_us\":%lld,\"scan_index\":%u,\"band\":\"%s\","
            "\"lo_mhz\":%u,\"hi_mhz\":%u,\"busy_pct\":%u,\"peak_db\":%d,"
            "\"explained\":%s,\"explained_by\":\"%s\",\"possibly_wide\":\"%s\",\"threat_level\":%d}",
            (long long)esp_timer_get_time(), scan, band, rg[j].lo, rg[j].hi, rg[j].busy,
            rg[j].peak, rg[j].why[0] ? "true" : "false", rg[j].why, rg[j].maybe,
            rg[j].why[0] || rg[j].maybe[0] ? 0 : 1));
}

static void emit_records(uint16_t scan)
{
    char env[2 * sizeof(s_sv.env) + 8];
    json_str(env, sizeof(env), s_sv.env);
    int k = snprintf(s_line, sizeof(s_line),
        "{\"type\":\"rf_survey\",\"ts_us\":%lld,\"scan_index\":%u,\"env\":\"%s\","
        "\"wifi_24\":%u,\"wifi_5\":%u,\"ble\":%u,\"ble_mesh\":%u,\"ble_mesh_unprov\":%u,"
        "\"ble_mesh_proxy\":%u,\"ieee154\":%s,\"sdr\":%s",
        (long long)esp_timer_get_time(), scan, env, s_sv.wifi24, s_sv.wifi5, s_sv.ble,
        s_sv.mesh_nodes, s_sv.mesh_unprov, s_sv.mesh_proxy,
        s_sv.has_z ? "true" : "false", s_sv.has_sdr ? "true" : "false");
    if (s_sv.has_z) {
        k += snprintf(s_line + k, ROOM(k),
            ",\"z_dwell_s\":%u,\"z_frames\":%lu,\"z_tx_events\":%lu,\"z_ch_frames\":[",
            s_sv.z.dwell_s, (unsigned long)s_sv.z.frames, (unsigned long)s_sv.z.tx_events);
        for (int c = 0; c < 16; c++) k += snprintf(s_line + k, ROOM(k), "%s%lu", c ? "," : "", (unsigned long)s_sv.z.ch_frames[c]);
        k += snprintf(s_line + k, ROOM(k), "],\"z_ch_rssi_max\":[");
        for (int c = 0; c < 16; c++) k += snprintf(s_line + k, ROOM(k), "%s%d", c ? "," : "", s_sv.z.ch_rssi_max[c]);
        k += snprintf(s_line + k, ROOM(k), "]");
    }
    if (s_sv.has_sdr)
        k += snprintf(s_line + k, ROOM(k), ",\"sdr_passes\":%u,\"sdr_gain\":%d,\"sdr_clipped\":%lu",
                      s_sv.sdr.passes, s_sv.sdr.gain, (unsigned long)s_sv.sdr.clipped);
    k += snprintf(s_line + k, ROOM(k), "}");
    put(k);

    for (unsigned i = 0; s_sv.has_z && i < s_sv.z.nnet; i++) {
        const scr_154_net_t *n = &s_sv.z.net[i];
        char name[40], xp[17] = "";
        json_str(name, sizeof(name), n->name);
        if (n->has_ext_pan) for (int b = 0; b < 8; b++) snprintf(xp + 2 * b, 3, "%02x", n->ext_pan[b]);
        put(snprintf(s_line, sizeof(s_line),
            "{\"type\":\"ieee154_net\",\"ts_us\":%lld,\"scan_index\":%u,\"pan\":\"%04x\","
            "\"channel\":%u,\"freq_mhz\":%u,\"kind\":\"%s\",\"devices\":%u,\"frames\":%lu,"
            "\"rssi\":%d,\"permit_join\":%s,\"ext_pan\":\"%s\",\"name\":\"%s\",\"threat_level\":%d}",
            (long long)esp_timer_get_time(), scan, n->pan, n->channel, 2405 + 5 * (n->channel - 11),
            kind_str(n->kind), n->devices, (unsigned long)n->frames, n->rssi_max,
            n->permit_join ? "true" : "false", xp, name, n->permit_join ? 1 : 0));
    }
    if (s_sv.has_sdr) {
        emit_spectrum(scan, "2.4", SCR_SDR24_F0, SCR_SDR24_RES, SCR_SDR24_N, s_sv.sdr.peak24, s_sv.sdr.busy24, s_sv.sdr.floor24);
        emit_spectrum(scan, "5", SCR_SDR5_F0, SCR_SDR5_RES, SCR_SDR5_N, s_sv.sdr.peak5, s_sv.sdr.busy5, s_sv.sdr.floor5);
        emit_regions(scan, "2.4", SCR_SDR24_F0, SCR_SDR24_RES, SCR_SDR24_N, s_sv.sdr.peak24, s_sv.sdr.busy24, s_sv.sdr.floor24, true);
        emit_regions(scan, "5", SCR_SDR5_F0, SCR_SDR5_RES, SCR_SDR5_N, s_sv.sdr.peak5, s_sv.sdr.busy5, s_sv.sdr.floor5, false);
    }
}

static void build_rows(void)
{
    s_nrows = 0; s_built = true;
    memset(s_sec, 0, sizeof(s_sec));
    if (!s_have) return;
    row(2, "SURVEY %s", s_sv.env[0] ? s_sv.env : "(no environment)");
    row(0, "WiFi 2.4: %u  5: %u  BLE: %u", s_sv.wifi24, s_sv.wifi5, s_sv.ble);

    s_sec[WSC5_SV_MESH] = s_nrows;
    row(2, "ZIGBEE / THREAD / MESH");
    if (!s_sv.has_z) row(3, "  stage did not report");
    else {
        if (s_sv.z.tx_events) row(3, "  !! %lu radio TX events", (unsigned long)s_sv.z.tx_events);
        if (!s_sv.z.nnet) row(1, "  none heard");
        for (unsigned k = 0; k < s_sv.z.nnet; k++) {
            const scr_154_net_t *n = &s_sv.z.net[k];
            const char *kind = n->kind == 1 ? "Zigbee" : n->kind == 2 ? "Thread" : "Mesh";
            row(0, "%s %04X ch%u %ddBm", kind, n->pan, n->channel, n->rssi_max);
            if (n->name[0]) row(1, "  \"%s\"", n->name);
            else if (n->frames <= 1) row(1, "  heard once");
            if (n->permit_join) row(3, "  open to join");
            row(1, "  %u dev  %lu frames", n->devices, (unsigned long)n->frames);
        }
        row(1, "  %lu frames, %us/channel", (unsigned long)s_sv.z.frames, s_sv.z.dwell_s);
    }
    row(2, "BLUETOOTH MESH");
    if (!s_sv.mesh_nodes) row(1, "  none heard");
    else {
        row(0, "  %u mesh node%s", s_sv.mesh_nodes, s_sv.mesh_nodes == 1 ? "" : "s");
        if (s_sv.mesh_proxy)  row(1, "  %u offer GATT proxy", s_sv.mesh_proxy);
        if (s_sv.mesh_unprov) row(3, "  %u unprovisioned", s_sv.mesh_unprov);
    }

    s_sec[WSC5_SV_RF] = s_nrows;
    row(2, "RF ENERGY 2.4 GHz");
    if (!s_sv.has_sdr) row(3, "  stage did not report");
    else {
        regions(SCR_SDR24_F0, SCR_SDR24_RES, SCR_SDR24_N, s_sv.sdr.peak24, s_sv.sdr.busy24, s_sv.sdr.floor24, true);
        row(1, "  2400: own spur, ignored");
        row(2, "RF ENERGY 5 GHz");
        regions(SCR_SDR5_F0, SCR_SDR5_RES, SCR_SDR5_N, s_sv.sdr.peak5, s_sv.sdr.busy5, s_sv.sdr.floor5, false);
        if (s_sv.sdr.clipped) row(1, "  %lu samples clipped", (unsigned long)s_sv.sdr.clipped);
        row(1, "  %u passes, floor %d/%d dB", s_sv.sdr.passes, s_sv.sdr.floor24, s_sv.sdr.floor5);
    }
    s_sec[WSC5_SV_SECTIONS] = s_nrows;
}

unsigned wsc5_survey_sec_rows(int sec)
{
    load();
    if (!s_built) build_rows();
    if (!s_have || sec < 0 || sec >= WSC5_SV_SECTIONS) return 0;
    return s_sec[sec + 1] - s_sec[sec];
}

const char *wsc5_survey_sec_row(int sec, unsigned i, uint16_t *hint)
{
    if (sec < 0 || sec >= WSC5_SV_SECTIONS) { *hint = 1; return ""; }
    return wsc5_survey_row(s_sec[sec] + i, hint);
}

int wsc5_survey_mesh_nets(void)
{
    load();
    if (!s_have) return -1;
    return (s_sv.has_z ? s_sv.z.nnet : 0) + (s_sv.mesh_nodes ? 1 : 0);
}

bool wsc5_survey_has_rf(void)
{
    load();
    return s_have && s_sv.has_sdr;
}

unsigned wsc5_survey_rows(void)
{
    load();
    if (!s_built) build_rows();
    return s_nrows;
}

const char *wsc5_survey_row(unsigned i, uint16_t *hint)
{
    if (i >= s_nrows) { *hint = 1; return ""; }
    *hint = s_hint[i];
    return s_row[i];
}
