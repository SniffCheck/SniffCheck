#include "tds3_blocks.h"
#include "tds3_devices.h"
#include "tds3_guard.h"
#include "tds3_sentinel.h"
#include "tds3_model.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

#include <stdio.h>
#include "esp_attr.h"
#include <string.h>

#define TH tds3_theme()

static const char *class_label(uint8_t c)
{
    static const char *const L[] = {
        "unknown", "enterprise AP", "consumer AP", "IoT hub", "IoT leaf",
        "mobile", "camera", "investigation", "maker board", "dev module",
        "beacon", "tracker", "wearable", "medical", "automotive", "standards",
        "attack signal", "phone", "tablet", "laptop", "audio", "access control",
        "infrastructure", "payment", "vehicle", "drone", "surveillance OUI",
        "rogue hardware",
    };
    return (c < sizeof(L) / sizeof(L[0])) ? L[c] : "other";
}

static int rssi_pct(int rssi)
{
    const int p = (rssi + 90) * 100 / 60;
    return p < 0 ? 0 : (p > 100 ? 100 : p);
}

static void muted(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static void count_tile(lv_obj_t *row, const char *label, unsigned n,
                       lv_color_t colour, lv_event_cb_t cb)
{
    lv_obj_t *b = lv_button_create(row);
    lv_obj_set_width(b, lv_pct(48));
    lv_obj_set_height(b, 50);
    lv_obj_set_style_bg_color(b, tds3_col(TH->panel_alt), 0);
    lv_obj_set_style_bg_color(b, tds3_col(TH->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(b, 8, 0);
    lv_obj_set_style_border_width(b, 2, 0);
    lv_obj_set_style_border_color(b, tds3_col(TH->border), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_set_style_pad_all(b, 3, 0);
    lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE);
    if (cb) {
        lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    } else {

        lv_obj_remove_flag(b, LV_OBJ_FLAG_CLICKABLE);
    }

    char v[12];
    snprintf(v, sizeof(v), "%u", n);
    lv_obj_t *num = lv_label_create(b);
    lv_label_set_text(num, v);
    lv_obj_set_style_text_color(num, colour, 0);
    lv_obj_align(num, LV_ALIGN_TOP_LEFT, 2, 0);

    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, label);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_width(l, lv_pct(96));
    lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    lv_obj_align(l, LV_ALIGN_BOTTOM_LEFT, 2, 0);
}

static lv_obj_t *tile_row(lv_obj_t *p)
{
    lv_obj_t *row = lv_obj_create(p);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_set_style_pad_row(row, 5, 0);
    lv_obj_set_style_pad_column(row, 5, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW_WRAP);
    return row;
}

static void go_wifi(lv_event_t *e)     { (void)e; tds3_devices_wifi_open(); }
static void go_ble(lv_event_t *e)      { (void)e; tds3_devices_ble_open(); }
static void go_chan(lv_event_t *e)     { (void)e; tds3_devices_channels_open(); }
static void go_compare(lv_event_t *e)  { (void)e; tds3_devices_compare_open(); }
static void go_trackers(lv_event_t *e) { (void)e; tds3_devices_trackers_open(); }
static void go_drones(lv_event_t *e)   { (void)e; tds3_devices_drones_open(); }
static void go_alerts(lv_event_t *e)   { (void)e; tds3_devices_alerts_open(); }
static void go_guard(lv_event_t *e)    { (void)e; tds3_guard_open(); }

static bool blk_tiles(lv_obj_t *p)
{
    tds3_counts_t c;
    tds3_model_counts(&c);
    if (!c.aps && !c.bles) {
        return false;
    }

    lv_obj_t *row = tile_row(p);
    count_tile(row, "Wi-Fi", c.aps, tds3_col(TH->wifi), go_wifi);
    count_tile(row, "BLE", c.bles, tds3_col(TH->ble), go_ble);
    count_tile(row, "chan", c.channels_used, tds3_col(TH->text), go_chan);
    count_tile(row, "scans", c.sessions, tds3_col(TH->text), go_compare);

    if (c.flagged || c.trackers || c.drones) {
        count_tile(row, "flagged", c.flagged,
                   tds3_col(c.flagged ? TH->bad : TH->good), go_alerts);
        count_tile(row, "trackers", c.trackers,
                   tds3_col(c.trackers_separated ? TH->bad : TH->text),
                   go_trackers);
        if (c.drones) {
            count_tile(row, "drones", c.drones, tds3_col(TH->drone), go_drones);
        }
        if (c.trackers_separated) {
            count_tile(row, "away from owner", c.trackers_separated,
                       tds3_col(TH->bad), go_trackers);
        }
    }

    if (c.ap_full || c.ble_full) {
        muted(p, "table full - counts are a floor");
    }
    return true;
}

EXT_RAM_BSS_ATTR static tds3_ap_t  s_scratch_aps[TDS3_MODEL_APS];
EXT_RAM_BSS_ATTR static tds3_ble_t s_scratch_bles[TDS3_MODEL_BLES];

static lv_color_t threat_colour(uint8_t lvl)
{
    return tds3_col(lvl >= 3 ? TH->bad : lvl == 2 ? TH->caution
                  : lvl == 1 ? TH->warn : TH->good);
}

static bool blk_verdict(lv_obj_t *p)
{
    tds3_counts_t c;
    tds3_model_counts(&c);
    if (!c.aps && !c.bles) {
        return false;
    }

    char v[32];
    snprintf(v, sizeof(v), "%s", nr_threat_name(c.worst_threat));
    tds3_w_row(p, "worst threat seen", v, threat_colour(c.worst_threat));
    snprintf(v, sizeof(v), "%u of %u", (unsigned)c.flagged,
             (unsigned)(c.aps + c.bles));
    tds3_w_row(p, "devices flagged", v,
               tds3_col(c.flagged ? TH->caution : TH->good));

    muted(p, c.flagged
             ? "Open Alerts for what fired and why. Every level here has named "
               "rules behind it."
             : "Nothing scored above none this session.");
    return true;
}

static bool blk_threat_chart(lv_obj_t *p)
{

    uint16_t lvl[4] = {0};
    bool scored = false;

    tds3_ap_t *aps = s_scratch_aps;
    tds3_ble_t *bles = s_scratch_bles;
    const int na = tds3_model_copy_aps(aps, TDS3_MODEL_APS);
    const int nb = tds3_model_copy_bles(bles, TDS3_MODEL_BLES);

    for (int i = 0; i < na; i++) {
        if (aps[i].scored) {
            scored = true;
            lvl[aps[i].threat_level & 3]++;
        }
    }
    for (int i = 0; i < nb; i++) {
        if (bles[i].scored) {
            scored = true;
            lvl[bles[i].threat_level & 3]++;
        }
    }
    if (!scored) {
        return false;
    }

    uint16_t peak = 1;
    for (int i = 0; i < 4; i++) {
        if (lvl[i] > peak) {
            peak = lvl[i];
        }
    }

    char v[12];
    for (int i = 0; i < 4; i++) {
        snprintf(v, sizeof(v), "%u", (unsigned)lvl[i]);
        tds3_w_bar(p, nr_threat_name((uint8_t)i), v, lvl[i] * 100 / peak,
                   threat_colour((uint8_t)i));
    }
    return true;
}

static bool blk_top_threat(lv_obj_t *p)
{
    tds3_ap_t *aps = s_scratch_aps;
    tds3_ble_t *bles = s_scratch_bles;
    const int na = tds3_model_copy_aps(aps, TDS3_MODEL_APS);
    const int nb = tds3_model_copy_bles(bles, TDS3_MODEL_BLES);

    int shown = 0;
    char v[24];

    for (int level = 3; level >= 1 && shown < 6; level--) {
        for (int i = 0; i < na && shown < 6; i++) {
            if (!aps[i].scored || aps[i].threat_level != level) {
                continue;
            }
            snprintf(v, sizeof(v), "%s %d dBm", nr_threat_name((uint8_t)level),
                     (int)aps[i].rssi);
            tds3_w_row(p, aps[i].ssid_len ? aps[i].ssid : "(hidden)", v,
                       threat_colour((uint8_t)level));
            shown++;
        }
        for (int i = 0; i < nb && shown < 6; i++) {
            if (!bles[i].scored || bles[i].threat_level != level) {
                continue;
            }
            snprintf(v, sizeof(v), "%s %d dBm", nr_threat_name((uint8_t)level),
                     (int)bles[i].rssi);
            tds3_w_row(p, bles[i].name_len ? bles[i].name
                          : (bles[i].vendor[0] ? bles[i].vendor : "(unnamed)"),
                       v, threat_colour((uint8_t)level));
            shown++;
        }
    }
    return shown > 0;
}

static bool blk_vendors(lv_obj_t *p)
{
    tds3_ap_t *aps = s_scratch_aps;
    tds3_ble_t *bles = s_scratch_bles;
    const int na = tds3_model_copy_aps(aps, TDS3_MODEL_APS);
    const int nb = tds3_model_copy_bles(bles, TDS3_MODEL_BLES);

    struct { const char *name; uint16_t n; } v[16] = {0};
    int nv = 0, none = 0;

    for (int pass = 0; pass < 2; pass++) {
        const int n = pass ? nb : na;
        for (int i = 0; i < n; i++) {
            const char *name = pass ? bles[i].vendor : aps[i].vendor;
            if (!name || !name[0]) {
                none++;
                continue;
            }
            int k = 0;
            for (; k < nv; k++) {
                if (strcmp(v[k].name, name) == 0) {
                    v[k].n++;
                    break;
                }
            }
            if (k == nv && nv < 16) {
                v[nv].name = name;
                v[nv].n = 1;
                nv++;
            }
        }
    }
    if (!nv) {
        return false;
    }

    for (int i = 0; i < nv; i++) {
        int best = i;
        for (int j = i + 1; j < nv; j++) {
            if (v[j].n > v[best].n) {
                best = j;
            }
        }
        if (best != i) {
            const typeof(v[0]) t = v[i];
            v[i] = v[best];
            v[best] = t;
        }
    }

    char b[12];
    const uint16_t peak = v[0].n ? v[0].n : 1;
    for (int i = 0; i < nv && i < 6; i++) {
        snprintf(b, sizeof(b), "%u", (unsigned)v[i].n);
        tds3_w_bar(p, v[i].name, b, v[i].n * 100 / peak,
                   tds3_col(TH->series[i % 6]));
    }

    if (none) {
        snprintf(b, sizeof(b), "%d", none);
        tds3_w_row(p, "no vendor resolved", b, tds3_col(TH->muted));
    }
    return true;
}

static bool blk_sentinel(lv_obj_t *p)
{
    const int hits = tds3_sentinel_hit_count();
    const bool armed = tds3_sentinel_armed();
    char v[32];

    tds3_w_row(p, "guard dog", armed ? "armed" : "disarmed",
               tds3_col(armed ? TH->good : TH->muted));
    snprintf(v, sizeof(v), "%d of %d", __builtin_popcount(tds3_sentinel_mask()),
             TDS3_SENT_COUNT);
    tds3_w_row(p, "signatures on", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d", hits);
    tds3_w_row(p, "detections", v, tds3_col(hits ? TH->bad : TH->good));

    lv_obj_t *row = tile_row(p);
    count_tile(row, "detections", (unsigned)hits,
               tds3_col(hits ? TH->bad : TH->good), go_guard);
    count_tile(row, "you flagged", (unsigned)tds3_sentinel_watch_count(),
               tds3_col(TH->text), go_guard);
    return true;
}

static bool blk_watch(lv_obj_t *p)
{
    const int n = tds3_sentinel_watch_count();
    if (!n) {
        return false;
    }
    char v[28];
    for (int i = 0; i < n && i < 6; i++) {
        const tds3_watch_t *w = tds3_sentinel_watch_at(i);
        if (w->pref_len >= 6) {
            snprintf(v, sizeof(v), "%02X:%02X:%02X:%02X:%02X:%02X",
                     w->mac[0], w->mac[1], w->mac[2],
                     w->mac[3], w->mac[4], w->mac[5]);
        } else {
            snprintf(v, sizeof(v), "%02X:%02X:%02X:xx", w->mac[0], w->mac[1],
                     w->mac[2]);
        }
        tds3_w_row(p, w->name, v, tds3_col(TH->text));
    }
    if (n > 6) {
        snprintf(v, sizeof(v), "and %d more", n - 6);
        muted(p, v);
    }
    return true;
}

static bool blk_secpost(lv_obj_t *p)
{
    tds3_ap_t *aps = s_scratch_aps;
    const int na = tds3_model_copy_aps(aps, TDS3_MODEL_APS);

    int scored = 0, open_n = 0, wep = 0, wpa2 = 0, wpa3 = 0, wps = 0, nopmf = 0;
    for (int i = 0; i < na; i++) {
        if (!aps[i].scored) {
            continue;
        }
        scored++;
        switch (aps[i].auth) {
        case 0: open_n++; break;
        case 1: wep++;    break;
        case 6: case 7: wpa3++; break;
        default: wpa2++;  break;
        }
        if (aps[i].ap_flags & NR_APF_WPS) {
            wps++;
        }
        if ((aps[i].ap_flags & NR_APF_RSN) && !(aps[i].ap_flags & NR_APF_PMF_REQ)) {
            nopmf++;
        }
    }
    if (!scored) {
        return false;
    }

    char v[16];
    snprintf(v, sizeof(v), "%d", open_n);
    tds3_w_row(p, "open", v, tds3_col(open_n ? TH->caution : TH->good));
    snprintf(v, sizeof(v), "%d", wep);
    tds3_w_row(p, "WEP", v, tds3_col(wep ? TH->bad : TH->good));
    snprintf(v, sizeof(v), "%d", wpa2);
    tds3_w_row(p, "WPA2", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d", wpa3);
    tds3_w_row(p, "WPA3 / SAE", v, tds3_col(TH->good));
    snprintf(v, sizeof(v), "%d", wps);
    tds3_w_row(p, "WPS reachable", v, tds3_col(wps ? TH->caution : TH->good));
    snprintf(v, sizeof(v), "%d of %d", nopmf, scored);
    tds3_w_row(p, "no PMF required", v, tds3_col(nopmf ? TH->caution : TH->good));

    if (scored < na) {
        snprintf(v, sizeof(v), "%d unscored", na - scored);
        tds3_w_row(p, "not counted", v, tds3_col(TH->muted));
    }
    return true;
}

static bool blk_channels(lv_obj_t *p)
{
    uint16_t ch24[15];
    tds3_model_chan24(ch24);

    uint8_t c5[24];
    uint16_t n5[24];
    const int five = tds3_model_chan5(c5, n5, 24);

    uint16_t peak = 1;
    for (int i = 1; i <= 14; i++) {
        if (ch24[i] > peak) {
            peak = ch24[i];
        }
    }
    for (int i = 0; i < five; i++) {
        if (n5[i] > peak) {
            peak = n5[i];
        }
    }

    bool any = false;
    char label[16], val[16];
    for (int i = 1; i <= 14; i++) {
        if (!ch24[i]) {
            continue;
        }
        any = true;
        snprintf(label, sizeof(label), "ch %d", i);
        snprintf(val, sizeof(val), "%u", (unsigned)ch24[i]);
        tds3_w_bar(p, label, val, ch24[i] * 100 / peak, tds3_col(TH->wifi));
    }
    for (int i = 0; i < five; i++) {
        any = true;
        snprintf(label, sizeof(label), "ch %u", (unsigned)c5[i]);
        snprintf(val, sizeof(val), "%u", (unsigned)n5[i]);
        tds3_w_bar(p, label, val, n5[i] * 100 / peak, tds3_col(TH->series[5]));
    }
    return any;
}

static bool blk_spectrum(lv_obj_t *p)
{
    tds3_counts_t c;
    tds3_model_counts(&c);
    if (!c.aps) {
        return false;
    }

    char v[24];
    const int p24 = c.ap_24 * 100 / c.aps;
    snprintf(v, sizeof(v), "%u AP", (unsigned)c.ap_24);
    tds3_w_bar(p, "2.4 GHz", v, p24, tds3_col(TH->series[0]));
    snprintf(v, sizeof(v), "%u AP", (unsigned)c.ap_5);
    tds3_w_bar(p, "5 GHz", v, 100 - p24, tds3_col(TH->series[5]));

    muted(p, "radio is 2.4 + 5 GHz only");
    return true;
}

static bool blk_crowd(lv_obj_t *p)
{
    tds3_counts_t c;
    tds3_model_counts(&c);
    const int total = c.aps + c.bles;
    if (!total) {
        return false;
    }

    const char *word;
    lv_color_t colour;
    if (total < 15) {
        word = "quiet";
        colour = tds3_col(TH->good);
    } else if (total < 45) {
        word = "moderate";
        colour = tds3_col(TH->warn);
    } else if (total < 120) {
        word = "busy";
        colour = tds3_col(TH->caution);
    } else {
        word = "crowded";
        colour = tds3_col(TH->bad);
    }

    char v[24];
    snprintf(v, sizeof(v), "%d devices", total);
    tds3_w_row(p, word, v, colour);

    char line[48];
    snprintf(line, sizeof(line), "%u Wi-Fi on %u ch, %u BLE",
             (unsigned)c.aps, (unsigned)c.channels_used, (unsigned)c.bles);
    muted(p, line);
    return true;
}

static bool blk_env(lv_obj_t *p)
{
    tds3_counts_t c;
    tds3_model_counts(&c);
    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);

    if (!c.aps && !c.bles && !g.seen) {
        return false;
    }

    char v[32];
    const char *fix =
        !g.seen ? "no node" :
        g.state == TDS3_GPS_FIX ? "fix" :

        g.state == TDS3_GPS_SEARCHING ? "..." :
        g.state == TDS3_GPS_SILENT ? "silent" : "not detected";
    snprintf(v, sizeof(v), "%s", fix);
    tds3_w_row(p, "Position", v,
               tds3_col(g.state == TDS3_GPS_FIX ? TH->good : TH->muted));

    if (g.state == TDS3_GPS_FIX) {
        snprintf(v, sizeof(v), "%u", (unsigned)g.sats);
        tds3_w_row(p, "Satellites", v, tds3_col(TH->text));
    }

    snprintf(v, sizeof(v), "%s",
             c.ap_5 == 0 ? "2.4 only" : (c.ap_24 == 0 ? "5 only" : "both bands"));
    tds3_w_row(p, "Bands in use", v, tds3_col(TH->text));

    if (c.strongest_ap > INT8_MIN) {
        snprintf(v, sizeof(v), "%d dBm", (int)c.strongest_ap);
        tds3_w_row(p, "Closest AP", v, tds3_col(TH->text));
    }
    return true;
}

static bool blk_top_signal(lv_obj_t *p)
{
    tds3_ap_t aps[5];
    const int n = tds3_model_top_aps(aps, 5);
    if (!n) {
        return false;
    }

    char label[40], v[16];
    for (int i = 0; i < n; i++) {
        if (aps[i].ssid_len) {
            snprintf(label, sizeof(label), "%.*s",
                     (int)aps[i].ssid_len, aps[i].ssid);
        } else {

            snprintf(label, sizeof(label), "(hidden) %02X%02X%02X",
                     aps[i].bssid[3], aps[i].bssid[4], aps[i].bssid[5]);
        }
        snprintf(v, sizeof(v), "%d dBm", (int)aps[i].rssi);
        tds3_w_bar(p, label, v, rssi_pct(aps[i].rssi), tds3_col(TH->wifi));
    }

    tds3_ble_t bles[3];
    const int m = tds3_model_top_bles(bles, 3);
    for (int i = 0; i < m; i++) {
        if (bles[i].name_len) {
            snprintf(label, sizeof(label), "%.*s",
                     (int)bles[i].name_len, bles[i].name);
        } else {
            snprintf(label, sizeof(label), "BLE %02X%02X%02X",
                     bles[i].addr[3], bles[i].addr[4], bles[i].addr[5]);
        }
        snprintf(v, sizeof(v), "%d dBm", (int)bles[i].rssi);
        tds3_w_bar(p, label, v, rssi_pct(bles[i].rssi), tds3_col(TH->ble));
    }
    return true;
}

static bool blk_signal_chart(lv_obj_t *p)
{

    enum { CHART_APS = TDS3_MODEL_APS > 64 ? 64 : TDS3_MODEL_APS };
    tds3_ap_t *aps = s_scratch_aps;
    const int n = tds3_model_top_aps(aps, CHART_APS);
    if (!n) {
        return false;
    }

    static const char *const names[5] = {
        "-30..-42", "-42..-54", "-54..-66", "-66..-78", "-78..-90",
    };
    uint16_t hist[5] = {0};
    for (int i = 0; i < n; i++) {
        int b = (-30 - aps[i].rssi) / 12;
        if (b < 0) {
            b = 0;
        } else if (b > 4) {
            b = 4;
        }
        hist[b]++;
    }

    uint16_t peak = 1;
    for (int i = 0; i < 5; i++) {
        if (hist[i] > peak) {
            peak = hist[i];
        }
    }
    char v[12];
    for (int i = 0; i < 5; i++) {
        snprintf(v, sizeof(v), "%u", (unsigned)hist[i]);
        tds3_w_bar(p, names[i], v, hist[i] * 100 / peak, tds3_col(TH->series[i]));
    }
    if (n == CHART_APS) {
        muted(p, "strongest 64 only");
    }
    return true;
}

static bool blk_chanpress(lv_obj_t *p)
{

    tds3_ap_t *aps = s_scratch_aps;
    const int n = tds3_model_top_aps(aps, 64);
    if (!n) {
        return false;
    }

    uint32_t press[15] = {0};
    uint32_t five = 0;
    for (int i = 0; i < n; i++) {
        const int w = rssi_pct(aps[i].rssi) + 1;
        if (!aps[i].band_5g && aps[i].channel >= 1 && aps[i].channel <= 14) {
            press[aps[i].channel] += (uint32_t)w;
        } else {
            five += (uint32_t)w;
        }
    }

    uint32_t peak = 1;
    for (int i = 1; i <= 14; i++) {
        if (press[i] > peak) {
            peak = press[i];
        }
    }
    if (five > peak) {
        peak = five;
    }

    bool any = false;
    char label[16], v[16];
    for (int i = 1; i <= 14; i++) {
        if (!press[i]) {
            continue;
        }
        any = true;
        snprintf(label, sizeof(label), "ch %d", i);
        snprintf(v, sizeof(v), "%lu", (unsigned long)press[i]);
        tds3_w_bar(p, label, v, (int)(press[i] * 100 / peak), tds3_col(TH->wifi));
    }
    if (five) {
        any = true;
        snprintf(v, sizeof(v), "%lu", (unsigned long)five);
        tds3_w_bar(p, "5 GHz", v, (int)(five * 100 / peak), tds3_col(TH->series[5]));
    }
    return any;
}

static bool blk_devmix(lv_obj_t *p)
{
    uint16_t mix[TDS3_MODEL_CLASSES];
    tds3_model_class_mix(mix);

    uint16_t total = 0, peak = 1;
    for (int i = 0; i < TDS3_MODEL_CLASSES; i++) {
        total += mix[i];
        if (i && mix[i] > peak) {
            peak = mix[i];
        }
    }
    if (!total) {
        return false;
    }

    int shown = 0;
    char v[16];
    for (int i = 1; i < TDS3_MODEL_CLASSES && shown < 6; i++) {
        if (!mix[i]) {
            continue;
        }
        snprintf(v, sizeof(v), "%u", (unsigned)mix[i]);
        tds3_w_bar(p, class_label((uint8_t)i), v, mix[i] * 100 / peak,
                   tds3_col(TH->series[shown % 6]));
        shown++;
    }

    if (mix[0]) {

        char line[64];
        snprintf(line, sizeof(line), "%u of %u unclassified (no EUI db yet)",
                 (unsigned)mix[0], (unsigned)total);
        muted(p, line);
    }
    return shown > 0 || mix[0] > 0;
}

static bool blk_crossscan(lv_obj_t *p)
{
    tds3_session_t h[8];
    const int n = tds3_model_history(h, 8);
    if (!n) {
        return false;
    }

    uint16_t peak = 1;
    for (int i = 0; i < n; i++) {
        const uint16_t t = h[i].wifi + h[i].ble;
        if (t > peak) {
            peak = t;
        }
    }

    char label[20], v[24];
    for (int i = 0; i < n; i++) {
        const uint16_t t = h[i].wifi + h[i].ble;
        snprintf(label, sizeof(label), "scan %lu", (unsigned long)h[i].seq);
        snprintf(v, sizeof(v), "%uw %ub", (unsigned)h[i].wifi, (unsigned)h[i].ble);
        tds3_w_bar(p, label, v, t * 100 / peak, tds3_col(TH->series[i % 6]));
    }

    muted(p, "node's own counts, newest last");
    return true;
}

static bool blk_memory(lv_obj_t *p)
{
    const tds3_health_t *h = tds3_ui_health();
    char v[24];

    snprintf(v, sizeof(v), "%lu kB", (unsigned long)h->head_internal_kb);
    tds3_w_row(p, "head internal", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%lu kB", (unsigned long)h->head_psram_kb);
    tds3_w_row(p, "head PSRAM", v, tds3_col(TH->text));

    if (h->link_up) {
        snprintf(v, sizeof(v), "%lu kB", (unsigned long)h->node_heap_kb);
        tds3_w_row(p, "node internal", v, tds3_col(TH->text));
        snprintf(v, sizeof(v), "%lu kB", (unsigned long)h->node_psram_kb);
        tds3_w_row(p, "node PSRAM", v, tds3_col(TH->text));
    } else {
        muted(p, "node figures need the link");
    }
    return true;
}

static bool blk_health(lv_obj_t *p)
{
    const tds3_health_t *h = tds3_ui_health();
    char v[32];

    tds3_w_row(p, "link", h->link_up ? "attached" : "down",
               tds3_col(h->link_up ? TH->good : TH->bad));
    snprintf(v, sizeof(v), "0x%02X", (unsigned)h->node_addr);
    tds3_w_row(p, "node", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%lu kB/s", (unsigned long)h->kbps);
    tds3_w_row(p, "rate", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%lu", (unsigned long)h->pulls);
    tds3_w_row(p, "pulls", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%lu", (unsigned long)h->link_drops);
    tds3_w_row(p, "drops", v,
               tds3_col(h->link_drops ? TH->caution : TH->text));
    snprintf(v, sizeof(v), "%lu s", (unsigned long)h->head_uptime_s);
    tds3_w_row(p, "head up", v, tds3_col(TH->text));
    if (h->batt_readable) {
        snprintf(v, sizeof(v), "%lu.%02lu V",
                 (unsigned long)(h->batt_mv / 1000),
                 (unsigned long)((h->batt_mv % 1000) / 10));
        tds3_w_row(p, "battery", v, tds3_col(TH->text));
    } else {
        tds3_w_row(p, "battery", "on USB", tds3_col(TH->muted));
    }
    return true;
}

static bool blk_pcap(lv_obj_t *p)
{
    (void)p;
    return false;
}

static bool blk_unavailable(lv_obj_t *p)
{
    (void)p;
    return false;
}

static const tds3_block_t s_blocks[] = {
    { "dogpark", "Dog Park (cluster control)", TDS3_IC_HOME, false, true,
      blk_unavailable, "Cluster only." },
    { "epup", "ePup (learning brain)", TDS3_IC_CHIP, false, true,
      blk_unavailable, "Cluster only." },
    { "sentinel", "Guard Dog (watch list & trackers)", TDS3_IC_POLICE, true, false,
      blk_sentinel, NULL },
    { "environ", "Environments (place memory)", TDS3_IC_HOME, false, true,
      blk_unavailable, "Cluster only - not ported to the head." },
    { "health", "Cluster health (nodes / traffic)", TDS3_IC_CHIP, false, false,
      blk_health, NULL },
    { "sentstat", "Guard Dog stats (lifetime)", TDS3_IC_POLICE, false, true,
      blk_unavailable,
      "Lifetime counts need durable storage - detections are session-only "
      "until the SD shield lands." },
    { "activity", "Activity log (cluster history)", TDS3_IC_FILE, false, true,
      blk_unavailable, "Cluster only." },
    { "verdict", "Worst-threat verdict", TDS3_IC_ALERT, true, false,
      blk_verdict, "Nothing seen yet." },
    { "tiles", "Count tiles", TDS3_IC_TABS, true, false, blk_tiles,
      "Nothing seen yet." },
    { "channels", "Channel chips", TDS3_IC_WIFI, true, false, blk_channels,
      "No Wi-Fi seen yet." },
    { "env", "Environment indicators", TDS3_IC_HOME, true, false, blk_env,
      "Nothing to indicate yet." },
    { "crowd", "RF environment estimate", TDS3_IC_SIGNAL, true, false, blk_crowd,
      "Nothing seen yet." },
    { "crossscan", "Scan timeline (multi-scan)", TDS3_IC_ROTATE, true, false,
      blk_crossscan, "Fills in from the second scan." },
    { "pcap", "Packet-capture status", TDS3_IC_DOWNLOAD, true, false, blk_pcap,
      "Summaries travel the link, not packets." },
    { "c_threat", "Chart: threat distribution", TDS3_IC_ALERT, false, false,
      blk_threat_chart, "Nothing scored yet." },
    { "c_signal", "Chart: signal strength", TDS3_IC_SIGNAL, false, false,
      blk_signal_chart, "No Wi-Fi seen yet." },
    { "top_signal", "List: strongest signals", TDS3_IC_SIGNAL, false, false,
      blk_top_signal, "Nothing seen yet." },
    { "top_threat", "List: top threats", TDS3_IC_ALERT, false, false,
      blk_top_threat, "Nothing flagged this session." },
    { "privsum", "Privacy exposure", TDS3_IC_PRIVACY, false, false,
      blk_unavailable,
      "Needs full capture records." },
    { "clustersum", "Clusters (identity grouping)", TDS3_IC_CHAIN, false, false,
      blk_unavailable, "Not ported to the head." },
    { "watch", "Watchlist (your flags)", TDS3_IC_WATCH, false, false,
      blk_watch, "You have not flagged anything yet." },
    { "spectrum", "RF Spectrum (shares)", TDS3_IC_RADIO, false, false,
      blk_spectrum, "No Wi-Fi seen yet." },
    { "chanpress", "Channel pressure (signal-weighted)", TDS3_IC_WIFI, false, false,
      blk_chanpress, "No Wi-Fi seen yet." },
    { "secpost", "Security posture (Wi-Fi crypto)", TDS3_IC_ROUTER, false, false,
      blk_secpost, "No scored Wi-Fi yet." },
    { "vendors", "Vendor landscape", TDS3_IC_NIC, false, false, blk_vendors,
      "No vendors resolved yet." },
    { "devmix", "Device mix", TDS3_IC_LAPTOP, false, false, blk_devmix,
      "No BLE seen yet." },
    { "secdeep", "Security deep dive", TDS3_IC_ROUTER_ENT, false, false,
      blk_unavailable,
      "Needs the RSN cipher suites, which the link does not carry - the "
      "posture block above has what does." },
    { "memory", "Memory (developer, device only)", TDS3_IC_CHIP, false, false,
      blk_memory, NULL },
};

bool tds3_block_is_stub(const tds3_block_t *b)
{
    return b && b->render == blk_unavailable;
}

int tds3_blocks_count(void)
{
    return (int)(sizeof(s_blocks) / sizeof(s_blocks[0]));
}

const tds3_block_t *tds3_block_at(int i)
{
    if (i < 0 || i >= tds3_blocks_count()) {
        return NULL;
    }
    return &s_blocks[i];
}

int tds3_block_index(const char *id)
{
    if (!id) {
        return -1;
    }
    for (int i = 0; i < tds3_blocks_count(); i++) {
        if (strcmp(s_blocks[i].id, id) == 0) {
            return i;
        }
    }
    return -1;
}

const tds3_block_t *tds3_block_by_id(const char *id)
{
    const int i = tds3_block_index(id);
    return i < 0 ? NULL : &s_blocks[i];
}
