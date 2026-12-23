#include "sv_radio.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "sv_classify.h"
#include "sv_detect.h"
#include "tds3_eui.h"
#include "tds3_model.h"
#include "tds3_sentinel.h"

#include "drone_rid.h"
#include "sv_env.h"
#include "sv_seg.h"
#include "eui_db.h"
#include "node_records.h"

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "host/ble_gap.h"
#include "host/ble_hs.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"

static const char *TAG = "sv_radio";

static volatile bool s_scan_on;

static volatile bool s_ble_paused;
static volatile bool s_run_over;
static node_plan_t s_plan;
static int64_t s_run_end_us;

static volatile bool s_focus;
static uint8_t s_focus_mac[6];
static uint8_t s_focus_src;
static volatile uint8_t s_focus_ch;

static bool s_ap_up;
static uint8_t s_ap_ch = 6;
static esp_netif_t *s_netif_sta, *s_netif_ap;
static SemaphoreHandle_t s_wifi_lock;
static SemaphoreHandle_t s_env_lock;

static sv_radio_stats_t s_stats;

enum { EV_STA = 1, EV_PROBE, EV_RSSI, EV_RID };

typedef struct {
    uint8_t kind;
    uint8_t mac[6];
    int8_t  rssi;
    uint8_t ch;
    uint8_t ssid_len;
    union {
        char ssid[33];
        struct {
            char    id[21];
            uint8_t ua_type;
            int32_t lat, lon, alt;
        } rid;
    } u;
} sniff_ev_t;

#define EVQ_DEPTH 96
static QueueHandle_t s_evq;

#define RL_SLOTS 64
static struct {
    uint8_t  mac[6];
    uint8_t  kind;
    uint32_t tick;
} s_rl[RL_SLOTS];
static uint8_t s_rl_next;

static bool rate_ok(const uint8_t *mac, uint8_t kind)
{
    const uint32_t now = xTaskGetTickCount();
    for (int i = 0; i < RL_SLOTS; i++) {
        if (s_rl[i].kind == kind && memcmp(s_rl[i].mac, mac, 6) == 0) {
            if (now - s_rl[i].tick < pdMS_TO_TICKS(2500)) {
                return false;
            }
            s_rl[i].tick = now;
            return true;
        }
    }
    memcpy(s_rl[s_rl_next].mac, mac, 6);
    s_rl[s_rl_next].kind = kind;
    s_rl[s_rl_next].tick = now;
    s_rl_next = (uint8_t)((s_rl_next + 1) % RL_SLOTS);
    return true;
}

static inline bool is_focus(const uint8_t *mac)
{
    return s_focus && memcmp(mac, s_focus_mac, 6) == 0;
}

static void post(const sniff_ev_t *ev)
{
    if (xQueueSend(s_evq, ev, 0) != pdTRUE) {
        s_stats.dropped++;
    }
}

static const uint8_t RID_OUI[3] = { 0xFA, 0x0B, 0xBC };

static void sniff_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *p = buf;
    const uint8_t *f = p->payload;
    int len = (int)p->rx_ctrl.sig_len - 4;
    if (len < 24) {
        return;
    }
    s_stats.frames++;

    const uint8_t fc0 = f[0], fc1 = f[1];
    const uint8_t ftype = (fc0 >> 2) & 3, sub = (fc0 >> 4) & 0xF;
    const uint8_t *a2 = f + 10;
    const int8_t rssi = (int8_t)p->rx_ctrl.rssi;
    const uint8_t ch = (uint8_t)p->rx_ctrl.channel;

    sniff_ev_t ev;

    if (type == WIFI_PKT_MGMT && ftype == 0) {
        if (sub == 4) {
            s_stats.probes++;
            if (a2[0] & 0x01) {
                return;
            }
            if (!is_focus(a2) && !rate_ok(a2, EV_PROBE)) {
                return;
            }
            memset(&ev, 0, sizeof(ev));
            ev.kind = EV_PROBE;
            memcpy(ev.mac, a2, 6);
            ev.rssi = rssi;
            ev.ch = ch;
            const uint8_t *ie = f + 24;
            if (len >= 26 && ie[0] == 0) {
                const uint8_t sl = ie[1] > 32 ? 32 : ie[1];
                if (26 + sl <= len) {
                    memcpy(ev.u.ssid, ie + 2, sl);
                    ev.ssid_len = sl;
                }
            }
            post(&ev);
            return;
        }
        if (sub == 8) {
            if (is_focus(a2)) {
                memset(&ev, 0, sizeof(ev));
                ev.kind = EV_RSSI;
                memcpy(ev.mac, a2, 6);
                ev.rssi = rssi;
                ev.ch = ch;
                post(&ev);
            }

            int off = 36;
            while (off + 2 <= len) {
                const uint8_t id = f[off], il = f[off + 1];
                if (off + 2 + il > len) {
                    break;
                }
                if (id == 221 && il >= 4 && memcmp(f + off + 2, RID_OUI, 3) == 0) {
                    if (!rate_ok(a2, EV_RID)) {
                        return;
                    }
                    drone_rid_t d;
                    if (drone_rid_decode_wifi_beacon(f + off + 2, il, &d)) {
                        memset(&ev, 0, sizeof(ev));
                        ev.kind = EV_RID;
                        memcpy(ev.mac, a2, 6);
                        ev.rssi = rssi;
                        ev.ch = ch;
                        memcpy(ev.u.rid.id, d.id, sizeof(ev.u.rid.id));
                        ev.u.rid.ua_type = d.ua_type;
                        ev.u.rid.lat = d.lat;
                        ev.u.rid.lon = d.lon;
                        ev.u.rid.alt = d.alt_m;
                        post(&ev);
                    }
                    return;
                }
                off += 2 + il;
            }
        }
        return;
    }

    if (type == WIFI_PKT_DATA && ftype == 2) {

        const bool to_ds = fc1 & 0x01, from_ds = fc1 & 0x02;
        if (!to_ds || from_ds) {
            return;
        }
        if (a2[0] & 0x01) {
            return;
        }
        const bool focused = is_focus(a2);

        if ((a2[0] & 0x02) && !focused) {
            return;
        }
        if (!focused && !rate_ok(a2, EV_STA)) {
            return;
        }
        memset(&ev, 0, sizeof(ev));
        ev.kind = focused ? EV_RSSI : EV_STA;
        memcpy(ev.mac, a2, 6);
        ev.rssi = rssi;
        ev.ch = ch;
        post(&ev);
    }
}

static uint8_t threat_of(uint8_t conf)
{
    switch (sv_conf_bucket(conf)) {
    case SV_CONF_CONFIRMED: return 3;
    case SV_CONF_LIKELY:    return 2;
    default:                return 1;
    }
}

static void oui_facts(const uint8_t mac[6], const char **vendor, uint16_t *flags,
                      uint8_t *cls)
{
    *vendor = NULL;
    *flags = 0;
    *cls = 0;
    if (mac[0] & 0x02) {
        return;
    }
    *vendor = tds3_eui_vendor(mac);
    if (tds3_eui_ready()) {
        eui_lookup(mac, flags, cls);
    }
}

static void handle_ev(const sniff_ev_t *ev)
{
    if (ev->kind == EV_RSSI) {
        sv_detect_rssi(ev->mac, s_focus_src, ev->rssi);
        return;
    }

    sv_obs_t o = {0};
    o.mac = ev->mac;
    o.company_id = 0xFFFF;
    o.random_addr = (ev->mac[0] & 0x02) != 0;
    oui_facts(ev->mac, &o.vendor, &o.eui_flags, &o.eui_class);

    char ssid[33] = {0};
    if (ev->kind == EV_PROBE) {
        memcpy(ssid, ev->u.ssid, ev->ssid_len);
        o.src = SV_SRC_PROBE;
        o.name = ssid;
        o.wildcard_probe = ev->ssid_len == 0;
    } else if (ev->kind == EV_STA) {
        o.src = SV_SRC_STA;
        s_stats.clients++;
    } else if (ev->kind == EV_RID) {
        o.src = SV_SRC_AP;
        o.rid = true;
        snprintf(ssid, sizeof(ssid), "%.20s", ev->u.rid.id);
        o.name = ssid;

        nr_drone_t d = {0};
        d.h.type = NR_TYPE_DRONE;
        d.h.len = sizeof(d);
        memcpy(d.addr, ev->mac, 6);
        d.rssi = ev->rssi;
        d.ua_type = ev->u.rid.ua_type;
        d.bearer = DRONE_RID_BEARER_WIFI_BEACON;
        d.lat_e7 = ev->u.rid.lat;
        d.lon_e7 = ev->u.rid.lon;
        d.alt_m = ev->u.rid.alt;
        memcpy(d.uas_id, ev->u.rid.id, sizeof(d.uas_id));
        tds3_model_add_drone(&d);
    }

    if (is_focus(ev->mac) && sv_detect_known(ev->mac, o.src)) {
        sv_detect_rssi(ev->mac, o.src, ev->rssi);
        return;
    }
    sv_verdict_t v;
    if (sv_classify(&o, &v)) {
        sv_detect_note(&o, &v, ev->rssi, ev->ch);

        seg_obs_t so = { .mac = ev->mac, .src = o.src,
                         .flags = SEG_OF_FLAGGED | (o.random_addr ? SEG_OF_RANDOM : 0),
                         .cat = v.cat, .conf = v.conf, .rssi = ev->rssi,
                         .name = ssid[0] ? ssid : NULL };
        sv_seg_obs(&so);
    }
}

static void drain(TickType_t wait)
{
    sniff_ev_t ev;
    while (xQueueReceive(s_evq, &ev, wait) == pdTRUE) {
        handle_ev(&ev);
        wait = 0;
    }
}

#define BLE_ROWS 256
#define BLE_FLAGGED_STALE_MS (10u * 60u * 1000u)

typedef struct {
    uint8_t  mac[6];
    bool     used;
    bool     dirty;
    bool     classified;
    bool     flagged;
    int8_t   rssi, rssi_min, rssi_max;
    int8_t   tx_power;
    uint16_t adv;
    uint16_t company_id;
    uint16_t eui_flags;
    uint8_t  eui_class;
    uint8_t  name_len;
    char     name[33];
    uint8_t  trk_kind;
    uint8_t  separated;
    bool     personal_audio;
    bool     ibeacon;
    uint8_t  ibeacon_id[20];
    uint16_t appearance;
    uint8_t  adv_logged;
    uint32_t adv_hash;
    uint8_t  apple_state;
    uint8_t  threat;
    uint8_t  addr_type;
    uint8_t  cat, conf;
    uint32_t first_ms, last_ms;
} ble_row_t;

static ble_row_t *s_ble;
static SemaphoreHandle_t s_ble_lock;
static uint8_t s_own_addr_type;

static ble_row_t *ble_row(const uint8_t mac[6], uint32_t now_ms)
{
    int free_i = -1, oldest = -1, stale = -1;
    for (int i = 0; i < BLE_ROWS; i++) {
        if (!s_ble[i].used) {
            if (free_i < 0) {
                free_i = i;
            }
            continue;
        }
        if (memcmp(s_ble[i].mac, mac, 6) == 0) {
            return &s_ble[i];
        }

        if (!s_ble[i].flagged &&
            (oldest < 0 || s_ble[i].last_ms < s_ble[oldest].last_ms)) {
            oldest = i;
        }

        if (s_ble[i].flagged && !is_focus(s_ble[i].mac) &&
            now_ms - s_ble[i].last_ms > BLE_FLAGGED_STALE_MS &&
            (stale < 0 || s_ble[i].last_ms < s_ble[stale].last_ms)) {
            stale = i;
        }
    }
    const int i = free_i >= 0 ? free_i : oldest >= 0 ? oldest : stale;
    if (i < 0) {
        return NULL;
    }
    memset(&s_ble[i], 0, sizeof(s_ble[i]));
    memcpy(s_ble[i].mac, mac, 6);
    s_ble[i].used = true;
    s_ble[i].rssi_min = INT8_MAX;
    s_ble[i].rssi_max = INT8_MIN;
    s_ble[i].first_ms = now_ms;
    s_ble[i].company_id = 0xFFFF;
    s_stats.ble_devices++;
    return &s_ble[i];
}

static void adv_class(const struct ble_hs_adv_fields *f, uint16_t cid,
                      sv_obs_t *o)
{
    static const uint8_t RANK[] = {
        EUI_CLASS_SURVEILLANCE_CAM, EUI_CLASS_DRONE, EUI_CLASS_TRACKER,
        EUI_CLASS_SURVEILLANCE_OUI,
    };
    uint8_t best_rank = 0xFF;

    #define CONSIDER(cls, lbl)                                            \
        do {                                                              \
            for (uint8_t r_ = 0; r_ < sizeof(RANK); r_++) {               \
                if ((cls) == RANK[r_] && r_ < best_rank) {                \
                    best_rank = r_;                                       \
                    o->adv_class = (cls);                                 \
                    o->adv_label = (lbl);                                 \
                }                                                         \
            }                                                             \
        } while (0)

    uint16_t fl;
    uint8_t cl;
    const char *nm;
    if (!tds3_eui_ready()) {
        return;
    }
    if (cid != 0xFFFF && f->mfg_data_len > 2) {
        uint8_t st;
        nm = eui_match_mfg_data(cid, f->mfg_data + 2, f->mfg_data_len - 2, &fl,
                                &cl, &st);

        if (nm && !(cid == 0x004C && cl == EUI_CLASS_TRACKER)) {
            CONSIDER(cl, nm);
        }
    }
    if (cid != 0xFFFF) {
        nm = eui_lookup_company(cid, &fl, &cl);
        if (nm) {
            CONSIDER(cl, nm);
        }
    }
    for (int i = 0; i < f->num_uuids16; i++) {
        nm = eui_lookup_uuid16(f->uuids16[i].value, &fl, &cl);
        if (nm) {
            CONSIDER(cl, nm);
        }
    }
    if (f->name && f->name_len) {
        char n[33];
        const int l = f->name_len > 32 ? 32 : f->name_len;
        memcpy(n, f->name, l);
        n[l] = 0;
        uint8_t kind;
        nm = eui_match_name(n, &fl, &cl, &kind);
        if (nm) {
            CONSIDER(cl, nm);
        }
    }
    #undef CONSIDER
}

static void tracker_facts(const struct ble_hs_adv_fields *f, uint16_t cid,
                          ble_row_t *r)
{
    if (cid == 0x004C && f->mfg_data_len >= 5 && f->mfg_data[2] == 0x12 &&
        f->mfg_data[3] == 0x19) {

        r->trk_kind = NR_TRK_FIND_MY;
        r->apple_state = f->mfg_data[4];
        r->separated = !(r->apple_state & 0x20);
        return;
    }
    for (int i = 0; i < f->num_uuids16; i++) {
        switch (f->uuids16[i].value) {
        case 0xFEED: case 0xFEEC: r->trk_kind = NR_TRK_TILE; return;
        case 0xFD5A:              r->trk_kind = NR_TRK_SMARTTAG; return;
        case 0xFE33:              r->trk_kind = NR_TRK_CHIPOLO; return;
        default: break;
        }
    }
    if (f->svc_data_uuid16 && f->svc_data_uuid16_len >= 2) {
        const uint16_t u = f->svc_data_uuid16[0] | (f->svc_data_uuid16[1] << 8);
        if (u == 0xFD5A) {
            r->trk_kind = NR_TRK_SMARTTAG;
        } else if (u == 0xFEED || u == 0xFEEC) {
            r->trk_kind = NR_TRK_TILE;
        }
    }
}

static bool personal_audio(const struct ble_hs_adv_fields *f, uint16_t cid,
                           const char *name)
{

    if (f->appearance_is_present &&
        (SV_APPEAR_CAT(f->appearance) == SV_APPEAR_WEAR_AUDIO ||
         SV_APPEAR_CAT(f->appearance) == SV_APPEAR_HEARING_AID)) {
        return true;
    }

    if (cid == 0x004C && f->mfg_data_len >= 3 && f->mfg_data[2] == 0x07) {
        return true;
    }

    for (int i = 0; i < f->num_uuids16; i++) {
        if (f->uuids16[i].value == 0xFE2C) {
            return true;
        }
    }
    if (f->svc_data_uuid16 && f->svc_data_uuid16_len >= 2 &&
        (f->svc_data_uuid16[0] | (f->svc_data_uuid16[1] << 8)) == 0xFE2C) {
        return true;
    }
    static const char *const WORDS[] = {
        "airpods", "beats", "buds", "headphone", "headset", "earbud", "earphone",
        "wh-1000", "wf-1000", "bose", "jbl", "jabra", "soundcore", "sennheiser",
    };
    if (name && name[0]) {
        for (size_t w = 0; w < sizeof(WORDS) / sizeof(WORDS[0]); w++) {
            const size_t wl = strlen(WORDS[w]);
            for (const char *p = name; *p; p++) {
                if (strncasecmp(p, WORDS[w], wl) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

static bool ibeacon_of(const struct ble_hs_adv_fields *f, uint16_t cid,
                       uint8_t id[20])
{
    if (cid != 0x004C || f->mfg_data_len < 25 || f->mfg_data[2] != 0x02 ||
        f->mfg_data[3] != 0x15) {
        return false;
    }
    memcpy(id, f->mfg_data + 4, 20);
    return true;
}

static void log_adv(ble_row_t *r, const struct ble_gap_disc_desc *d)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < d->length_data; i++) {
        h = (h ^ d->data[i]) * 16777619u;
    }
    if (r->adv_logged >= 3 || h == r->adv_hash) {
        return;
    }
    r->adv_hash = h;
    r->adv_logged++;
    char hex[2 * 31 + 1];
    const int n = d->length_data > 31 ? 31 : d->length_data;
    for (int i = 0; i < n; i++) {
        snprintf(hex + 2 * i, 3, "%02X", d->data[i]);
    }
    hex[2 * n] = 0;
    ESP_LOGI(TAG, "adv %02X:%02X:%02X:%02X:%02X:%02X type %u evt %u: %s",
             r->mac[0], r->mac[1], r->mac[2], r->mac[3], r->mac[4], r->mac[5],
             (unsigned)d->addr.type, (unsigned)d->event_type, hex);
}

static void on_adv(const struct ble_gap_disc_desc *d)
{
    uint8_t mac[6];
    for (int i = 0; i < 6; i++) {
        mac[i] = d->addr.val[5 - i];
    }
    const int8_t rssi = d->rssi;
    const uint32_t now_ms = (uint32_t)(esp_timer_get_time() / 1000);
    s_stats.ble_adv++;

    struct ble_hs_adv_fields f;
    memset(&f, 0, sizeof(f));
    if (ble_hs_adv_parse_fields(&f, d->data, d->length_data) != 0) {
        return;
    }
    uint16_t cid = 0xFFFF;
    if (f.mfg_data && f.mfg_data_len >= 2) {
        cid = f.mfg_data[0] | (f.mfg_data[1] << 8);
    }

    xSemaphoreTake(s_ble_lock, portMAX_DELAY);
    ble_row_t *r = ble_row(mac, now_ms);
    if (!r) {
        xSemaphoreGive(s_ble_lock);
        return;
    }
    r->dirty = true;
    r->last_ms = now_ms;
    r->rssi = rssi;
    r->addr_type = d->addr.type;
    if (rssi < r->rssi_min) r->rssi_min = rssi;
    if (rssi > r->rssi_max) r->rssi_max = rssi;
    if (r->adv < UINT16_MAX) r->adv++;
    if (f.tx_pwr_lvl_is_present) r->tx_power = f.tx_pwr_lvl;
    if (cid != 0xFFFF) r->company_id = cid;

    bool reclassify = !r->classified;
    if (f.name && f.name_len && f.name_len > r->name_len) {
        r->name_len = f.name_len > 32 ? 32 : f.name_len;
        memcpy(r->name, f.name, r->name_len);
        r->name[r->name_len] = 0;
        reclassify = true;
    }
    if (f.appearance_is_present && f.appearance && f.appearance != r->appearance) {
        r->appearance = f.appearance;
        reclassify = true;
    }
    if (!r->personal_audio && personal_audio(&f, cid, r->name)) {
        r->personal_audio = true;
        reclassify = true;
    }
    if (!r->ibeacon && ibeacon_of(&f, cid, r->ibeacon_id)) {
        r->ibeacon = true;
        reclassify = true;
    }
    if (r->flagged) {
        log_adv(r, d);
    }
    if (!r->trk_kind) {
        tracker_facts(&f, cid, r);
        if (r->trk_kind) {
            reclassify = true;
        }
    } else if (cid == 0x004C && f.mfg_data_len >= 5 && f.mfg_data[2] == 0x12) {
        r->apple_state = f.mfg_data[4];
        if (!(r->apple_state & 0x20) && !r->separated) {
            r->separated = 1;
            reclassify = true;
        }
    }

    drone_rid_t rid;
    bool has_rid = false;
    if (f.svc_data_uuid16 && f.svc_data_uuid16_len > 3 &&
        drone_rid_decode(f.svc_data_uuid16, f.svc_data_uuid16_len, &rid)) {
        has_rid = true;
        reclassify = true;
    }

    const bool flagged = r->flagged;
    const uint8_t trk = r->trk_kind, sep = r->separated;
    const bool pers_audio = r->personal_audio, ibeacon = r->ibeacon;
    const uint16_t appearance = r->appearance;
    uint8_t ibeacon_id[20];
    memcpy(ibeacon_id, r->ibeacon_id, sizeof(ibeacon_id));
    char name[33];
    memcpy(name, r->name, sizeof(name));
    r->classified = true;
    xSemaphoreGive(s_ble_lock);

    if (is_focus(mac) && s_focus_src == SV_SRC_BLE) {
        sv_detect_rssi(mac, SV_SRC_BLE, rssi);
    } else if (flagged && !reclassify) {
        sv_detect_rssi(mac, SV_SRC_BLE, rssi);
    }
    if (!reclassify) {
        return;
    }

    sv_obs_t o = {0};
    o.src = SV_SRC_BLE;
    o.mac = mac;
    o.name = name[0] ? name : NULL;
    o.company_id = cid;
    o.company = cid != 0xFFFF ? tds3_eui_company(cid) : NULL;
    oui_facts(mac, &o.vendor, &o.eui_flags, &o.eui_class);

    o.random_addr = (d->addr.type & 1) != 0;
    if (o.random_addr) {
        o.vendor = NULL;
        o.eui_flags = 0;
        o.eui_class = 0;
    }
    adv_class(&f, cid, &o);
    for (int i = 0; i < f.num_uuids16 && o.n_uuid16 < SV_MAX_UUID16; i++) {
        o.uuid16[o.n_uuid16++] = f.uuids16[i].value;
    }
    o.rid = has_rid;
    o.tracker_kind = trk;
    o.separated = sep;
    o.personal_audio = pers_audio;
    o.ibeacon = ibeacon;
    memcpy(o.ibeacon_id, ibeacon_id, sizeof(o.ibeacon_id));
    o.appearance = appearance;

    sv_verdict_t v;
    if (!sv_classify(&o, &v)) {
        return;
    }
    sv_detect_note(&o, &v, rssi, 0);
    {
        seg_obs_t so = { .mac = mac, .src = SV_SRC_BLE,
                         .flags = SEG_OF_FLAGGED | (o.random_addr ? SEG_OF_RANDOM : 0),
                         .cat = v.cat, .conf = v.conf, .rssi = rssi,
                         .name = name[0] ? name : NULL };
        sv_seg_obs(&so);
    }

    xSemaphoreTake(s_ble_lock, portMAX_DELAY);
    r = ble_row(mac, now_ms);
    if (r) {
        if (!r->flagged) {
            log_adv(r, d);
        }
        r->flagged = true;
        if (v.conf >= r->conf) {
            r->cat = v.cat;
            r->conf = v.conf;
        }
        r->eui_class = o.eui_class;
        r->eui_flags = o.eui_flags;
        if (threat_of(v.conf) > r->threat) {
            r->threat = threat_of(v.conf);
        }
    }
    xSemaphoreGive(s_ble_lock);

    if (trk) {
        nr_tracker_t t = {0};
        t.h.type = NR_TYPE_TRACKER;
        t.h.len = sizeof(t);
        memcpy(t.addr, mac, 6);
        t.rssi = rssi;
        t.kind = trk;
        t.separated = sep;
        t.apple_state = 0;
        t.seen = 1;
        snprintf(t.name, sizeof(t.name), "%.23s", name[0] ? name : nr_tracker_kind_name(trk));
        snprintf(t.evidence, sizeof(t.evidence), "%.23s", v.why);
        tds3_model_add_tracker(&t);
    }
    if (has_rid) {
        nr_drone_t dr = {0};
        dr.h.type = NR_TYPE_DRONE;
        dr.h.len = sizeof(dr);
        memcpy(dr.addr, mac, 6);
        dr.rssi = rssi;
        dr.ua_type = rid.ua_type;
        dr.id_type = rid.id_type;
        dr.bearer = rid.bearer;
        dr.msg_mask = rid.msg_mask;
        dr.has_op_loc = rid.has_op_loc;
        dr.lat_e7 = rid.lat;
        dr.lon_e7 = rid.lon;
        dr.alt_m = rid.alt_m;
        dr.op_lat_e7 = rid.op_lat;
        dr.op_lon_e7 = rid.op_lon;
        dr.speed = rid.speed;
        dr.track = rid.track;
        memcpy(dr.uas_id, rid.id, sizeof(dr.uas_id));
        memcpy(dr.op_id, rid.op_id, sizeof(dr.op_id));
        tds3_model_add_drone(&dr);
    }
}

static int gap_event(struct ble_gap_event *ev, void *arg)
{
    (void)arg;
    switch (ev->type) {
    case BLE_GAP_EVENT_DISC:
        on_adv(&ev->disc);
        return 0;
    case BLE_GAP_EVENT_DISC_COMPLETE:
        ESP_LOGW(TAG, "BLE discovery ended (%d) - restarting", ev->disc_complete.reason);
        return 0;
    default:
        return 0;
    }
}

static void ble_start_disc(void)
{
    if (s_ble_paused) {
        return;
    }
    struct ble_gap_disc_params p = {
        .itvl = 0x60,
        .window = 0x30,
        .filter_policy = 0,
        .limited = 0,
        .passive = 1,
        .filter_duplicates = 0,
    };
    const int rc = ble_gap_disc(s_own_addr_type, BLE_HS_FOREVER, &p, gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "ble_gap_disc: %d", rc);
    } else {
        s_stats.ble_up = true;
        ESP_LOGI(TAG, "BLE: passive discovery running");
    }
}

static void on_sync(void)
{
    if (ble_hs_id_infer_auto(0, &s_own_addr_type) != 0) {
        s_own_addr_type = BLE_OWN_ADDR_PUBLIC;
    }
    ble_start_disc();
}

static void on_reset(int reason)
{
    s_stats.ble_up = false;
    ESP_LOGW(TAG, "BLE host reset: %d", reason);
}

static void ble_host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static esp_err_t ble_init(void)
{
    s_ble = heap_caps_calloc(BLE_ROWS, sizeof(ble_row_t),
                             MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_ble_lock = xSemaphoreCreateMutex();
    if (!s_ble || !s_ble_lock) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init: %s", esp_err_to_name(err));
        return err;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    nimble_port_freertos_init(ble_host_task);
    return ESP_OK;
}

static void ble_flush(void)
{
    if (!s_ble) {
        return;
    }
    static nr_ble_t out;
    for (int i = 0; i < BLE_ROWS; i++) {
        xSemaphoreTake(s_ble_lock, portMAX_DELAY);
        ble_row_t *r = &s_ble[i];
        if (!r->used || !r->dirty) {
            xSemaphoreGive(s_ble_lock);
            continue;
        }
        r->dirty = false;
        memset(&out, 0, sizeof(out));
        out.h.type = NR_TYPE_BLE;
        out.h.len = sizeof(out);
        memcpy(out.addr, r->mac, 6);
        out.rssi = r->rssi;
        out.tx_power = r->tx_power;
        out.name_len = r->name_len;
        memcpy(out.name, r->name, r->name_len);
        out.device_class = r->eui_class;
        out.threat_level = r->threat;
        out.eui_flags = r->eui_flags;
        out.company_id = r->company_id == 0xFFFF ? 0 : r->company_id;
        out.adv_frames = r->adv;
        out.rssi_min = r->rssi_min;
        out.rssi_max = r->rssi_max;
        out.ble_flags = (uint8_t)(((r->mac[0] & 0x02) ? NR_BLEF_RANDOM_ADDR : 0) |
                                  (r->trk_kind == NR_TRK_FIND_MY ? NR_BLEF_AIRTAG : 0) |
                                  (r->separated ? NR_BLEF_FINDMY_SEP : 0));

        if (r->eui_flags & (EUI_FLAG_SURVEILLANCE | EUI_FLAG_FCC_COVERED)) {
            out.rules |= NR_BLE_RULE_SURVEIL_VENDOR;
        }
        if (r->separated) {
            out.rules |= NR_BLE_RULE_FIND_MY_SEP;
        }

        const bool random = (r->addr_type & 1) != 0;
        const bool stable = !random || (r->mac[0] & 0xC0) == 0xC0;
        seg_obs_t so = { .mac = r->mac, .src = SV_SRC_BLE,
                         .flags = (uint8_t)((r->flagged ? SEG_OF_FLAGGED : 0) |
                                            (random ? SEG_OF_RANDOM : 0)),
                         .cat = r->cat, .conf = r->conf, .rssi = r->rssi };
        char nm[33];
        memcpy(nm, r->name, sizeof(nm));
        nm[32] = 0;
        so.name = nm[0] ? nm : NULL;
        const bool list = stable || r->flagged;
        uint8_t mac[6];
        memcpy(mac, r->mac, 6);
        xSemaphoreGive(s_ble_lock);
        tds3_model_add_ble(&out, out.h.len);
        if (list) {
            so.mac = mac;
            sv_seg_obs(&so);
        } else {
            sv_seg_crowd(mac);
        }
    }
}

#define SCAN_MAX 64
static wifi_ap_record_t *s_recs;

static void scan_pass(void)
{
    wifi_scan_config_t sc = {
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,

    };
    esp_wifi_set_promiscuous(false);
    const esp_err_t err = esp_wifi_scan_start(&sc, true);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "scan: %s", esp_err_to_name(err));
        return;
    }
    uint16_t n = SCAN_MAX;
    if (esp_wifi_scan_get_ap_records(&n, s_recs) != ESP_OK) {
        return;
    }
    s_stats.aps_seen = n;

    sv_radio_env_lock();
    sv_env_scan_begin();
    static nr_ap_t a;
    for (uint16_t i = 0; i < n; i++) {
        const wifi_ap_record_t *r = &s_recs[i];
        char ssid[33];
        memcpy(ssid, r->ssid, 32);
        ssid[32] = 0;

        sv_env_scan_ap(r->bssid, ssid, r->rssi);
        seg_obs_t so = { .mac = r->bssid, .src = SV_SRC_AP, .rssi = r->rssi,
                         .name = ssid[0] ? ssid : NULL };
        if (sv_env_landmark(r->bssid, ssid, &so.unit)) {
            so.flags |= SEG_OF_LANDMARK;
        }
        if (r->bssid[0] & 0x02) {
            so.flags |= SEG_OF_RANDOM;
        }

        sv_obs_t o = {0};
        o.src = SV_SRC_AP;
        o.mac = r->bssid;
        o.name = ssid[0] ? ssid : NULL;
        o.company_id = 0xFFFF;
        o.random_addr = (r->bssid[0] & 0x02) != 0;
        oui_facts(r->bssid, &o.vendor, &o.eui_flags, &o.eui_class);

        sv_verdict_t v;
        const bool hit = sv_classify(&o, &v);
        if (hit) {
            sv_detect_note(&o, &v, r->rssi, r->primary);
            so.flags |= SEG_OF_FLAGGED;
            so.cat = v.cat;
            so.conf = v.conf;
        }
        sv_seg_obs(&so);

        memset(&a, 0, sizeof(a));
        a.h.type = NR_TYPE_AP;
        a.h.len = sizeof(a);
        memcpy(a.bssid, r->bssid, 6);
        a.rssi = r->rssi;
        a.channel = r->primary;
        a.ssid_len = (uint8_t)strnlen(ssid, 32);
        memcpy(a.ssid, ssid, a.ssid_len);
        a.device_class = o.eui_class;
        a.auth = (uint8_t)r->authmode;
        a.eui_flags = o.eui_flags;
        a.ap_flags = (uint8_t)(r->wps ? NR_APF_WPS : 0);
        if (hit) {
            a.threat_level = threat_of(v.conf);
        }

        if (o.eui_flags & (EUI_FLAG_SURVEILLANCE | EUI_FLAG_FCC_COVERED)) {
            a.rules = NR_AP_RULE_SURVEIL_VENDOR;
        }
        tds3_model_add_ap(&a, a.h.len);
    }
    sv_env_scan_end();

    if (n > 0) {
        sv_env_status_t es;
        sv_env_entry_t pe;
        sv_env_status(&es);
        const bool have = es.cur >= 0 && sv_env_get(es.cur, &pe);
        sv_detect_set_place(have ? es.cur : -1, have ? pe.id : NULL);
    }
    sv_radio_env_unlock();
}

static bool chan_in_plan(uint8_t ch)
{
    const uint16_t m = s_plan.chan_mask & 0x7FFE;
    return m == 0 || (m & (1u << ch));
}

static void listen_on(uint8_t ch, uint32_t ms)
{
    if (!s_ap_up) {
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    }
    s_stats.channel = s_ap_up ? s_ap_ch : ch;
    const int64_t until = esp_timer_get_time() + (int64_t)ms * 1000;
    while (esp_timer_get_time() < until) {
        drain(pdMS_TO_TICKS(20));
    }
}

static void sweep_task(void *arg)
{
    (void)arg;
    const wifi_promiscuous_filter_t filt = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA,
    };
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(sniff_cb);

    tds3_model_reset();
    uint32_t session = 0;
    uint32_t ap_ticks = 0;

    for (;;) {
        sv_detect_tick();

        if (!s_scan_on || s_ble_paused) {
            esp_wifi_set_promiscuous(false);
            ble_flush();
            drain(pdMS_TO_TICKS(250));
            continue;
        }

        if (session == 0) {
            nr_session_t ns = { .h = { NR_TYPE_SESSION, sizeof(ns) } };
            ns.seq = ++session;
            ns.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
            tds3_model_add_session(&ns);
        }

        if (s_ap_up) {
            ble_flush();
            s_stats.channel = s_ap_ch;
            drain(pdMS_TO_TICKS(500));
            if ((++ap_ticks % 10) == 0) {
                tds3_sentinel_scan();
                s_stats.cycles++;
            }
            if (s_run_end_us && esp_timer_get_time() >= s_run_end_us) {
                s_run_end_us = 0;
                s_scan_on = false;
                s_run_over = true;
            }
            continue;
        }

        if (s_focus && s_focus_src != SV_SRC_BLE && s_focus_ch) {
            xSemaphoreTake(s_wifi_lock, portMAX_DELAY);
            esp_wifi_set_promiscuous(true);
            listen_on(s_focus_ch, 1000);
            xSemaphoreGive(s_wifi_lock);
            ble_flush();
            continue;
        }

        xSemaphoreTake(s_wifi_lock, portMAX_DELAY);
        scan_pass();
        esp_wifi_set_promiscuous(true);
        const uint32_t dwell = s_plan.dwell_ms ? s_plan.dwell_ms : 180;
        for (uint8_t ch = 1; ch <= 13 && s_scan_on; ch++) {
            if (chan_in_plan(ch)) {
                listen_on(ch, dwell);
            }
            if (s_focus) {
                break;
            }
        }
        esp_wifi_set_promiscuous(false);
        xSemaphoreGive(s_wifi_lock);

        ble_flush();
        tds3_sentinel_scan();
        s_stats.cycles++;

        if (s_run_end_us && esp_timer_get_time() >= s_run_end_us) {
            ESP_LOGI(TAG, "bounded run over after %u s", (unsigned)s_plan.secs);
            s_run_end_us = 0;
            s_scan_on = false;
            s_run_over = true;
        }
    }
}

static void on_rotate(const uint8_t old_mac[6], const uint8_t new_mac[6], uint8_t src)
{
    if (s_focus && s_focus_src == src && memcmp(s_focus_mac, old_mac, 6) == 0) {
        memcpy(s_focus_mac, new_mac, 6);
    }
    if (src == SV_SRC_BLE) {
        tds3_model_rekey_tracker(old_mac, new_mac);
    }
    sv_seg_rekey(old_mac, new_mac, src);
}

esp_err_t sv_radio_init(void)
{
    s_wifi_lock = xSemaphoreCreateMutex();
    s_env_lock = xSemaphoreCreateMutex();
    s_recs = heap_caps_calloc(SCAN_MAX, sizeof(wifi_ap_record_t),
                              MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    static StaticQueue_t qbuf;
    uint8_t *qstore = heap_caps_malloc(EVQ_DEPTH * sizeof(sniff_ev_t),
                                       MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_wifi_lock || !s_env_lock || !s_recs || !qstore) {
        return ESP_ERR_NO_MEM;
    }
    s_evq = xQueueCreateStatic(EVQ_DEPTH, sizeof(sniff_ev_t), qstore, &qbuf);
    sv_detect_set_rotate_cb(on_rotate);

    ESP_ERROR_CHECK(esp_netif_init());
    esp_err_t err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }
    s_netif_sta = esp_netif_create_default_wifi_sta();
    s_netif_ap = esp_netif_create_default_wifi_ap();

    const wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_init: %s", esp_err_to_name(err));
        return err;
    }
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_mode(WIFI_MODE_STA);
    err = esp_wifi_start();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_start: %s", esp_err_to_name(err));
        return err;
    }
    s_stats.wifi_up = true;

    sv_env_init();

    err = ble_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "BLE unavailable (%s) - Wi-Fi only", esp_err_to_name(err));
    }

    xTaskCreatePinnedToCore(sweep_task, "sv_sweep", 6144, NULL, 3, NULL, 0);
    ESP_LOGI(TAG, "radio up: Wi-Fi 2.4 GHz scan + monitor, BLE passive");
    return ESP_OK;
}

bool sv_radio_paused_for_ap(void)
{
    return s_ble_paused;
}

void sv_radio_set_scanning(bool on)
{

    if (s_ble_paused) {
        ESP_LOGI(TAG, "scanning stays off: the WebAP is up");
        return;
    }
    if (on && !s_scan_on) {
        s_run_over = false;
        s_run_end_us = s_plan.secs
            ? esp_timer_get_time() + (int64_t)s_plan.secs * 1000000 : 0;
    }
    if (!on) {
        s_run_end_us = 0;
    }
    s_scan_on = on;
    ESP_LOGI(TAG, "scanning %s", on ? "on" : "off");
}

bool sv_radio_scanning(void)
{
    return s_scan_on;
}

void sv_radio_set_plan(const node_plan_t *plan)
{
    if (!plan) {
        return;
    }
    s_plan = *plan;
    ESP_LOGI(TAG, "plan: mode %u dwell %u mask 0x%04x %us", (unsigned)plan->mode,
             (unsigned)plan->dwell_ms, (unsigned)plan->chan_mask,
             (unsigned)plan->secs);
}

bool sv_radio_run_over(void)
{
    return s_run_over;
}

void sv_radio_focus(const uint8_t mac[6], uint8_t src, uint8_t channel)
{
    memcpy(s_focus_mac, mac, 6);
    s_focus_src = src;
    s_focus_ch = channel;
    s_focus = true;
    sv_detect_focus(mac, src);
    ESP_LOGI(TAG, "hunting %02X:%02X:%02X:%02X:%02X:%02X (%s, ch %u)", mac[0],
             mac[1], mac[2], mac[3], mac[4], mac[5], sv_src_name(src),
             (unsigned)channel);
}

void sv_radio_unfocus(void)
{
    s_focus = false;
    sv_detect_unfocus();
}

esp_err_t sv_radio_ap_start(wifi_config_t *ap)
{
    if (!ap) {
        return ESP_ERR_INVALID_ARG;
    }

    s_scan_on = false;
    s_run_end_us = 0;
    s_ble_paused = true;
    const int brc = ble_gap_disc_cancel();
    if (brc == 0 || brc == BLE_HS_EALREADY) {
        s_stats.ble_up = false;
    }
    ESP_LOGI(TAG, "scanning paused for the WebAP (Wi-Fi and BLE; ble cancel %d)", brc);

    xSemaphoreTake(s_wifi_lock, portMAX_DELAY);
    s_ap_ch = ap->ap.channel ? ap->ap.channel : 6;

    esp_wifi_set_promiscuous(false);
    esp_wifi_scan_stop();
    esp_wifi_set_channel(s_ap_ch, WIFI_SECOND_CHAN_NONE);
    esp_err_t err = esp_wifi_set_mode(WIFI_MODE_APSTA);
    if (err == ESP_OK) {
        err = esp_wifi_set_config(WIFI_IF_AP, ap);
    }
    if (err == ESP_OK) {
        s_ap_up = true;
    }
    xSemaphoreGive(s_wifi_lock);
    ESP_LOGI(TAG, "AP on ch %u: %s (Wi-Fi scanning paused while it is up)",
             (unsigned)s_ap_ch, esp_err_to_name(err));
    return err;
}

esp_err_t sv_radio_ap_stop(void)
{
    xSemaphoreTake(s_wifi_lock, portMAX_DELAY);
    const esp_err_t err = esp_wifi_set_mode(WIFI_MODE_STA);
    s_ap_up = false;
    xSemaphoreGive(s_wifi_lock);

    s_ble_paused = false;
    ble_start_disc();
    ESP_LOGI(TAG, "WebAP down: scanning stays paused until Start");
    return err;
}

bool sv_radio_ap_up(void)
{
    return s_ap_up;
}

void sv_radio_stats(sv_radio_stats_t *out)
{
    if (out) {
        *out = s_stats;
    }
}

void sv_radio_env_lock(void)
{
    if (s_env_lock) {
        xSemaphoreTake(s_env_lock, portMAX_DELAY);
    }
}

void sv_radio_env_unlock(void)
{
    if (s_env_lock) {
        xSemaphoreGive(s_env_lock);
    }
}
