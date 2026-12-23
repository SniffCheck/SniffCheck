#include "tds3_ui.h"
#include "tds3_sleep.h"
#include "sv_clock.h"
#include "tds3_statusbar.h"
#include "sv_detect.h"
#include "sv_gps.h"
#include "sv_radio.h"
#include "sv_ui.h"
#include "tds3_display.h"
#include "tds3_nav.h"
#include "tds3_pins.h"
#include "tds3_popup.h"
#include "tds3_settings.h"
#include "tds3_ota.h"
#include "tds3_guard.h"
#include "tds3_sentinel.h"
#include "tds3_env.h"
#include "tds3_eui.h"
#include "tds3_sprites.h"
#include "tds3_theme.h"
#include "tds3_model.h"
#include "tds3_touch.h"
#include "tds3_credits.h"
#include "tds3_devices.h"
#include "tds3_qr.h"
#include "tds3_webap.h"
#include "tds3_scan.h"
#include "tds3_scantimer.h"
#include "tds3_summary.h"
#include "tds3_widgets.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "esp_check.h"
#include "esp_lcd_panel_ops.h"
#include "esp_log.h"
#include "esp_lvgl_port.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"

static const char *TAG = "tds3_ui";

#define UI_BUF_LINES TDS3_LCD_XFER_LINES

static lv_obj_t *s_home;
static lv_obj_t *s_status;
static lv_obj_t *s_gps_dot;
static lv_obj_t *s_gps_state;
static lv_obj_t *s_gps_detail;
static lv_obj_t *s_session_tile;
static char s_session_sub[48] = "waiting for the node";
static lv_obj_t *s_guard_tile;
static char s_guard_sub[48] = "disarmed";

static lv_obj_t *s_gps_body;
static lv_obj_t *s_health_body;
static lv_obj_t *s_theme_value;

static tds3_ui_gps_restart_fn s_gps_restart_cb;
static tds3_health_t s_health;

static tds3_gps_snap_t s_gps;

static char s_status_text[64] = "starting";

#define COL_BG     tds3_col(tds3_theme()->bg)
#define COL_PANEL  tds3_col(tds3_theme()->panel)
#define COL_BORDER tds3_col(tds3_theme()->border)
#define COL_TEXT   tds3_col(tds3_theme()->text)
#define COL_MUTED  tds3_col(tds3_theme()->muted)
#define COL_ACCENT tds3_col(tds3_theme()->accent)
#define COL_WARN   tds3_col(tds3_theme()->warn)
#define COL_GOOD   tds3_col(tds3_theme()->good)
#define COL_BAD    tds3_col(tds3_theme()->bad)
#define COL_DEAD   tds3_col(tds3_theme()->dead)

static void build_home(void);
static void fab_rebuild(void);
static void ap_page_open(lv_event_t *e);
static void credits_open(lv_event_t *e);
static void quick_item_clicked(lv_event_t *e);
static void gps_popup_open(lv_event_t *e);
static void session_tile_render(void);
static void guard_tile_render(void);

static void guard_open_cb(lv_event_t *e)
{
    (void)e;
    tds3_guard_open();
}

static void detections_open_cb(lv_event_t *e)
{
    (void)e;
    sv_ui_detections_open(0);
}

static void catalog_open_cb(lv_event_t *e)
{
    (void)e;
    sv_ui_catalog_open();
}

static void clear_detections_cb(lv_event_t *e)
{
    (void)e;
    sv_detect_clear();
    tds3_ui_set_status("Detections cleared");
}
static void session_popup_open(lv_event_t *e);
static void data_open(lv_event_t *e);

static void session_tile_render(void)
{
    tds3_counts_t n;
    tds3_model_counts(&n);

    if (n.flagged) {
        snprintf(s_session_sub, sizeof(s_session_sub),
                 "%u AP  %u BLE  %u flagged", (unsigned)n.aps,
                 (unsigned)n.bles, (unsigned)n.flagged);
    } else if (n.aps || n.bles) {
        snprintf(s_session_sub, sizeof(s_session_sub),
                 "%u AP  %u BLE  nothing flagged", (unsigned)n.aps,
                 (unsigned)n.bles);
    } else {
        snprintf(s_session_sub, sizeof(s_session_sub), "waiting for the node");
    }

    lv_obj_t *sub = tds3_w_tile_sub(s_session_tile);
    if (sub) {
        lv_label_set_text(sub, s_session_sub);
    }
}

static void guard_tile_render(void)
{
    const int unread = tds3_sentinel_unread();
    const int hits = tds3_sentinel_hit_count();
    const bool armed = tds3_sentinel_armed();

    if (unread) {
        snprintf(s_guard_sub, sizeof(s_guard_sub), "%d new detection%s",
                 unread, unread == 1 ? "" : "s");
    } else if (hits) {
        snprintf(s_guard_sub, sizeof(s_guard_sub), "%s - %d detection%s",
                 armed ? "armed" : "disarmed", hits, hits == 1 ? "" : "s");
    } else {
        snprintf(s_guard_sub, sizeof(s_guard_sub), "%s - nothing matched",
                 armed ? "armed" : "disarmed");
    }

    lv_obj_t *sub = tds3_w_tile_sub(s_guard_tile);
    if (sub) {
        lv_label_set_text(sub, s_guard_sub);
        lv_obj_set_style_text_color(sub,
                                    unread ? COL_BAD : COL_MUTED, 0);
    }
}

static void note_muted(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, COL_MUTED, 0);
    lv_label_set_text(l, text);
}
static void quick_edit_open_now(void);
static void quick_edit_open(lv_event_t *e);
static void firmware_page_open(lv_event_t *e);

static void clear_ref_on_delete(lv_event_t *e)
{
    lv_obj_t **ref = lv_event_get_user_data(e);
    if (ref) {
        *ref = NULL;
    }
}

static void page_owns_ref(lv_obj_t *content, lv_obj_t **ref)
{
    lv_obj_add_event_cb(lv_obj_get_parent(content), clear_ref_on_delete,
                        LV_EVENT_DELETE, ref);
}

static void gps_page_refresh(void)
{
    if (!s_gps_body) {
        return;
    }

    char buf[320];
    const char *fixname =
        s_gps.quality == 0 ? "none" :
        s_gps.quality == 1 ? "GPS" :
        s_gps.quality == 2 ? "DGPS" : "other";

    uint32_t pps_n = 0, pps_age = UINT32_MAX;
    sv_gps_wire_t pps_w;
    sv_gps_pps(&pps_n, &pps_age, &pps_w);
    uint32_t baud = 0;
    const sv_gps_wire_t tx_w = sv_gps_wire(&baud);
    char pps[24];
    if (pps_w == SV_GPS_WIRE_OK) {
        snprintf(pps, sizeof(pps), "%lu ok", (unsigned long)pps_n);
    } else if (pps_w == SV_GPS_WIRE_NO_REPLY) {
        snprintf(pps, sizeof(pps), "none, check wire");
    } else {
        snprintf(pps, sizeof(pps), "%lu, needs a fix", (unsigned long)pps_n);
    }
    const char *tx = tx_w == SV_GPS_WIRE_OK       ? "ok"
                   : tx_w == SV_GPS_WIRE_NO_REPLY ? "not heard, check"
                                                  : "testing";
    char link[24];
    snprintf(link, sizeof(link), "%lu baud", (unsigned long)baud);
    char clk[24];
    if (!sv_clock_now(clk, sizeof(clk), "%H:%M:%S %Z")) {
        snprintf(clk, sizeof(clk), "not set");
    }

    snprintf(buf, sizeof(buf),
             "fix   %s\n"
             "sats  %u\n"
             "hdop  %.2f\n"
             "alt   %.1f m\n"
             "valid %s\n"
             "age   %lu ms\n"
             "pps   %s\n"
             "cmds  %s\n"
             "link  %s\n"
             "clock %s\n"
             "\n%.6f\n%.6f",
             fixname, (unsigned)s_gps.sats, s_gps.hdop_e2 / 100.0,
             s_gps.alt_cm / 100.0, s_gps.valid ? "yes" : "no",
             (unsigned long)s_gps.age_ms, pps, tx, link, clk,
             s_gps.lat_e7 / 1e7, s_gps.lon_e7 / 1e7);

    lv_label_set_text(s_gps_body, buf);
}

static void gps_restart_clicked(lv_event_t *e)
{
    (void)e;

    if (s_gps_restart_cb) {
        s_gps_restart_cb();
    }
    if (s_gps_body) {
        lv_label_set_text(s_gps_body,
                          "Cold restart sent.\n\n"
                          "The receiver discards what it knew and starts over. "
                          "Expect 30s or more with a clear view of the sky.");
    }
}

static void gps_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("GPS");

    s_gps_body = tds3_w_card_text(c, "Receiver", TDS3_IC_RADIO);
    page_owns_ref(c, &s_gps_body);
    gps_page_refresh();

    tds3_w_button(c, "Cold restart", COL_WARN, gps_restart_clicked, NULL);

    lv_obj_t *note = tds3_w_label(c);
    lv_obj_set_style_text_color(note, COL_MUTED, 0);
    lv_label_set_text(note,
                      "The receiver is on the C5 node, so position is tagged "
                      "where it is measured. No link means no position.");
}

static void gps_card_render(void)
{
    if (!s_gps_dot) {
        return;
    }

    const char *label;
    lv_color_t colour;
    char detail[48];

    if (!s_gps.seen) {
        lv_obj_set_style_bg_color(s_gps_dot, COL_DEAD, 0);
        lv_label_set_text(s_gps_state, "GPS: waiting");
        lv_label_set_text(s_gps_detail, "");
        return;
    }

    switch (s_gps.state) {
    case TDS3_GPS_FIX:
        label = "GPS: fix";
        colour = COL_GOOD;
        snprintf(detail, sizeof(detail), "%u sats\n%.4f, %.4f",
                 (unsigned)s_gps.sats, s_gps.lat_e7 / 1e7, s_gps.lon_e7 / 1e7);
        break;
    case TDS3_GPS_SEARCHING:
        label = "GPS: searching";
        colour = COL_WARN;

        if (s_gps.hdop_e2 > 0) {
            snprintf(detail, sizeof(detail), "%u sats  hdop %.1f",
                     (unsigned)s_gps.sats, s_gps.hdop_e2 / 100.0);
        } else {
            snprintf(detail, sizeof(detail), "%u sats  needs sky view",
                     (unsigned)s_gps.sats);
        }
        break;
    case TDS3_GPS_SILENT:
        label = "GPS: no data";
        colour = COL_WARN;
        snprintf(detail, sizeof(detail), "was talking, went quiet");
        break;
    case TDS3_GPS_ABSENT:
    default:
        label = "GPS: not detected";
        colour = COL_DEAD;
        snprintf(detail, sizeof(detail), "check wiring / power");
        break;
    }

    lv_obj_set_style_bg_color(s_gps_dot, colour, 0);
    lv_label_set_text(s_gps_state, label);
    lv_label_set_text(s_gps_detail, detail);
}

static void build_gps_card(lv_obj_t *parent)
{
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_set_width(c, lv_pct(100));
    lv_obj_set_height(c, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(c, COL_PANEL, 0);
    lv_obj_set_style_border_width(c, 0, 0);
    lv_obj_set_style_radius(c, 8, 0);
    lv_obj_set_style_pad_all(c, 8, 0);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);

    s_gps_dot = lv_obj_create(c);
    lv_obj_set_size(s_gps_dot, 10, 10);
    lv_obj_set_style_radius(s_gps_dot, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_border_width(s_gps_dot, 0, 0);
    lv_obj_set_style_bg_color(s_gps_dot, COL_DEAD, 0);
    lv_obj_align(s_gps_dot, LV_ALIGN_TOP_LEFT, 0, 3);

    s_gps_state = lv_label_create(c);
    lv_label_set_text(s_gps_state, "GPS: waiting");
    lv_obj_set_style_text_color(s_gps_state, COL_TEXT, 0);
    lv_obj_align(s_gps_state, LV_ALIGN_TOP_LEFT, 18, 0);

    s_gps_detail = lv_label_create(c);
    lv_label_set_text(s_gps_detail, "");
    lv_obj_set_style_text_color(s_gps_detail, COL_MUTED, 0);
    lv_obj_set_style_text_font(s_gps_detail, &lv_font_montserrat_12, 0);

    lv_obj_set_width(s_gps_detail, lv_pct(84));
    lv_label_set_long_mode(s_gps_detail, LV_LABEL_LONG_WRAP);
    lv_obj_align(s_gps_detail, LV_ALIGN_TOP_LEFT, 18, 18);

    lv_obj_add_flag(c, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_add_event_cb(c, gps_popup_open, LV_EVENT_CLICKED, NULL);
}

static void gps_popup_open(lv_event_t *e)
{
    (void)e;
    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);

    lv_obj_t *body = tds3_popup_open("Position");
    char v[48];

    lv_obj_t *card = tds3_w_card(body, "Fix", TDS3_IC_RADIO);
    tds3_w_row(card, "state",
               !g.seen ? "no node" :
               g.state == TDS3_GPS_FIX ? "locked" :
               g.state == TDS3_GPS_SEARCHING ? "searching" :
               g.state == TDS3_GPS_SILENT ? "gone quiet" : "not detected",
               tds3_col(g.state == TDS3_GPS_FIX ? tds3_theme()->good
                      : g.state == TDS3_GPS_SEARCHING ? tds3_theme()->warn
                      : tds3_theme()->bad));
    snprintf(v, sizeof(v), "%u", (unsigned)g.sats);
    tds3_w_row(card, "satellites", v, COL_TEXT);

    if (g.quality) {
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(g.lat_e7 / 10000000),
                 (long)labs(g.lat_e7 % 10000000));
        tds3_w_row(card, "latitude", v, COL_TEXT);
        snprintf(v, sizeof(v), "%ld.%07ld", (long)(g.lon_e7 / 10000000),
                 (long)labs(g.lon_e7 % 10000000));
        tds3_w_row(card, "longitude", v, COL_TEXT);
        snprintf(v, sizeof(v), "%ld.%02ld m", (long)(g.alt_cm / 100),
                 (long)labs(g.alt_cm % 100));
        tds3_w_row(card, "altitude", v, COL_TEXT);
        snprintf(v, sizeof(v), "%u.%02u", (unsigned)(g.hdop_e2 / 100),
                 (unsigned)(g.hdop_e2 % 100));
        tds3_w_row(card, "HDOP", v, COL_TEXT);
    } else {
        lv_obj_t *l = tds3_w_label(card);
        lv_obj_set_style_text_color(l, COL_MUTED, 0);
        lv_label_set_text(l, g.state == TDS3_GPS_SEARCHING
                             ? "Talking, no lock yet. This wants a view of the "
                               "sky and up to a minute from cold."
                             : "No position. Check that the receiver is powered "
                               "and its data line reaches the node.");
    }

    lv_obj_t *raw = tds3_w_card(body, "Raw record", TDS3_IC_FILE);
    snprintf(v, sizeof(v), "%u", (unsigned)g.quality);
    tds3_popup_kv(raw, "quality (GGA)", v);
    snprintf(v, sizeof(v), "%s", g.valid ? "A (valid)" : "V (void)");
    tds3_popup_kv(raw, "rmc valid", v);
    if (g.age_ms == UINT32_MAX) {
        tds3_popup_kv(raw, "age", "nothing ever heard");
    } else {
        snprintf(v, sizeof(v), "%lu ms", (unsigned long)g.age_ms);
        tds3_popup_kv(raw, "age", v);
    }
    snprintf(v, sizeof(v), "%ld", (long)g.lat_e7);
    tds3_popup_kv(raw, "lat_e7", v);
    snprintf(v, sizeof(v), "%ld", (long)g.lon_e7);
    tds3_popup_kv(raw, "lon_e7", v);

    tds3_w_button(body, "Open GPS page", COL_ACCENT, gps_page_open, NULL);
}

static void session_popup_open(lv_event_t *e)
{
    (void)e;
    tds3_counts_t n;
    tds3_model_counts(&n);

    lv_obj_t *body = tds3_popup_open("This session");
    char v[40];

    lv_obj_t *card = tds3_w_card(body, "Seen", TDS3_IC_SCAN);
    snprintf(v, sizeof(v), "%u", (unsigned)n.aps);
    tds3_w_row(card, "Wi-Fi networks", v, tds3_col(tds3_theme()->wifi));
    snprintf(v, sizeof(v), "%u / %u", (unsigned)n.ap_24, (unsigned)n.ap_5);
    tds3_w_row(card, "2.4 / 5 GHz", v, COL_TEXT);
    snprintf(v, sizeof(v), "%u", (unsigned)n.bles);
    tds3_w_row(card, "BLE devices", v, tds3_col(tds3_theme()->ble));
    snprintf(v, sizeof(v), "%u", (unsigned)n.ble_named);
    tds3_w_row(card, "of those, named", v, COL_TEXT);
    snprintf(v, sizeof(v), "%u", (unsigned)n.channels_used);
    tds3_w_row(card, "channels in use", v, COL_TEXT);
    snprintf(v, sizeof(v), "%u", (unsigned)n.sessions);
    tds3_w_row(card, "scans", v, COL_TEXT);

    if (n.ap_full || n.ble_full) {
        note_muted(card, "A device table hit its ceiling this session - the "
                         "counts above are what fitted, not what was there.");
    }

    lv_obj_t *fc = tds3_w_card(body, "Findings", TDS3_IC_ALERT);
    snprintf(v, sizeof(v), "%u", (unsigned)n.flagged);
    tds3_w_row(fc, "flagged devices", v,
               tds3_col(n.flagged ? tds3_theme()->caution : tds3_theme()->good));
    tds3_w_row(fc, "worst level", nr_threat_name(n.worst_threat),
               tds3_col(n.worst_threat >= 3 ? tds3_theme()->bad
                      : n.worst_threat == 2 ? tds3_theme()->caution
                      : n.worst_threat == 1 ? tds3_theme()->warn
                                            : tds3_theme()->good));
    snprintf(v, sizeof(v), "%u", (unsigned)n.trackers);
    tds3_w_row(fc, "trackers", v, COL_TEXT);
    snprintf(v, sizeof(v), "%u", (unsigned)n.trackers_separated);
    tds3_w_row(fc, "away from owner", v,
               tds3_col(n.trackers_separated ? tds3_theme()->bad
                                             : tds3_theme()->good));
    snprintf(v, sizeof(v), "%u", (unsigned)n.drones);
    tds3_w_row(fc, "drones", v, COL_TEXT);

    tds3_w_button(body, "Open the data views", COL_ACCENT, data_open, NULL);
    if (tds3_sentinel_hit_count()) {
        tds3_w_button(body, "Guard Dog detections", COL_BAD, guard_open_cb, NULL);
    }
}

static void health_refresh(void)
{
    if (!s_health_body) {
        return;
    }

    const tds3_health_t *h = &s_health;
    char buf[512];

    sv_radio_stats_t rs;
    sv_radio_stats(&rs);
    snprintf(buf, sizeof(buf),
             "wifi   %s ch %u\n"
             "ble    %s\n"
             "cycles %lu\n"
             "aps    %lu last scan\n"
             "frames %lu\n"
             "probes %lu\n"
             "ble    %lu adv %lu dev\n"
             "drops  %lu\n"
             "\n"
             "heap   %lukB int\n"
             "psram  %lukB\n"
             "up     %lus\n"
             "euidb  %s\n"
             "batt   %s",
             rs.wifi_up ? (sv_radio_scanning() ? "scanning" : "idle") : "DOWN",
             (unsigned)rs.channel,
             rs.ble_up ? "listening" : "DOWN",
             (unsigned long)rs.cycles, (unsigned long)rs.aps_seen,
             (unsigned long)rs.frames, (unsigned long)rs.probes,
             (unsigned long)rs.ble_adv, (unsigned long)rs.ble_devices,
             (unsigned long)rs.dropped,
             (unsigned long)h->head_internal_kb, (unsigned long)h->head_psram_kb,
             (unsigned long)h->head_uptime_s,

             tds3_eui_ready() ? "loaded" : "MISSING",
             h->batt_readable ? "" : "on USB");

    if (h->batt_readable) {
        char b[32];
        snprintf(b, sizeof(b), "%lu.%02lu V",
                 (unsigned long)(h->batt_mv / 1000),
                 (unsigned long)((h->batt_mv % 1000) / 10));
        strncat(buf, b, sizeof(buf) - strlen(buf) - 1);
    }

    lv_label_set_text(s_health_body, buf);
}

static void health_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Device health");

    s_health_body = tds3_w_card_text(c, "Radio / memory / power", TDS3_IC_CHIP);
    page_owns_ref(c, &s_health_body);
    health_refresh();
}

bool tds3_scan_wanted(void)
{
    return sv_radio_scanning();
}

void tds3_scan_set(bool on)
{
    sv_radio_set_scanning(on);
}

static void scan_page_open(lv_event_t *e)
{
    (void)e;
    tds3_scan_page_open();
}

static void stub_page_open(lv_event_t *e)
{
    const char *const *pair = lv_event_get_user_data(e);
    lv_obj_t *c = tds3_nav_open(pair[0]);

    lv_obj_t *l = tds3_w_label(c);
    lv_obj_set_style_text_color(l, COL_MUTED, 0);
    lv_label_set_text(l, pair[1]);
}

static const char *const k_walk_page[2] = {
    "Walk",
    "Logging a walk to storage. Waiting on the SD shield.",
};

static void env_open_cb(lv_event_t *e)
{
    (void)e;
    tds3_env_open();
}

static void theme_page_open_now(void);
static void settings_page_open_now(void);

static bool s_theme_from_page;

static void theme_apply_async(void *arg)
{
    const tds3_theme_id_t id = (tds3_theme_id_t)(intptr_t)arg;

    if (!tds3_theme_set(id)) {
        return;
    }
    tds3_settings()->theme = (uint8_t)id;
    if (tds3_settings_save() != ESP_OK) {
        ESP_LOGW(TAG, "theme applied but not saved");
    }

    build_home();
    fab_rebuild();
    tds3_statusbar_rebuild();
    if (s_theme_from_page) {
        s_theme_from_page = false;
        settings_page_open_now();
        theme_page_open_now();
    }

    ESP_LOGI(TAG, "theme -> %s", tds3_theme_name(id));
}

static void theme_clicked(lv_event_t *e)
{
    const tds3_theme_id_t id = (tds3_theme_id_t)(intptr_t)lv_event_get_user_data(e);
    if (id == tds3_theme_id()) {
        return;
    }
    s_theme_from_page = true;
    lv_async_call(theme_apply_async, (void *)(intptr_t)id);
}

static void theme_page_open_now(void)
{
    lv_obj_t *c = tds3_nav_open("Theme");

    for (int i = 0; i < TDS3_THEME_COUNT; i++) {
        const bool active = (i == tds3_theme_id());
        tds3_w_tile(c, TDS3_IC_PALETTE, tds3_theme_name(i),
                    active ? "in use" : "tap to use",
                    theme_clicked, (void *)(intptr_t)i);
    }

    lv_obj_t *note = tds3_w_label(c);
    lv_obj_set_style_text_color(note, COL_MUTED, 0);
    lv_label_set_text(note, "Saved immediately. Survives a firmware update.");
}

static void theme_page_open(lv_event_t *e)
{
    (void)e;
    theme_page_open_now();
}

static void brightness_changed(lv_event_t *e)
{
    lv_obj_t *sl = lv_event_get_target(e);
    const int v = (int)lv_slider_get_value(sl);

    tds3_display_backlight(v);

    if (lv_event_get_code(e) == LV_EVENT_RELEASED) {
        tds3_settings()->brightness = (uint8_t)v;
        tds3_settings_save();
    }
}

static void tz_back_async(void *arg)
{
    (void)arg;
    tds3_nav_back();
}

static void tz_clicked(lv_event_t *e)
{
    const int idx = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_settings()->tz = (uint8_t)idx;
    tds3_settings_save();
    sv_clock_apply(idx);

    lv_async_call(tz_back_async, NULL);
}

static void tz_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Time zone");
    for (int i = 0; i < sv_clock_zone_count(); i++) {
        tds3_w_tile(c, TDS3_IC_WATCH, sv_clock_zone_name(i),
                    i == sv_clock_zone() ? "in use" : "tap to use",
                    tz_clicked, (void *)(intptr_t)i);
    }
    lv_obj_t *note = tds3_w_label(c);
    lv_obj_set_style_text_color(note, COL_MUTED, 0);
    lv_label_set_text(note, "The GPS gives UTC; this is what the clock, the sleep "
                            "screen and detection times are shown in. Daylight "
                            "saving is applied on its own.");
}

static void settings_page_open_now(void)
{
    lv_obj_t *c = tds3_nav_open("Settings");

    lv_obj_t *t = tds3_w_tile(c, TDS3_IC_PALETTE, "Theme",
                              tds3_theme_name(tds3_theme_id()),
                              theme_page_open, NULL);

    s_theme_value = t;
    page_owns_ref(c, &s_theme_value);

    lv_obj_t *bl = lv_label_create(c);
    lv_label_set_text(bl, "Brightness");
    lv_obj_set_style_text_color(bl, COL_TEXT, 0);

    lv_obj_t *sl = lv_slider_create(c);
    lv_obj_set_width(sl, lv_pct(100));

    lv_slider_set_range(sl, 5, 100);
    lv_slider_set_value(sl, tds3_settings()->brightness, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(sl, COL_BORDER, LV_PART_MAIN);
    lv_obj_set_style_bg_color(sl, COL_ACCENT, LV_PART_INDICATOR);
    lv_obj_set_style_bg_color(sl, COL_ACCENT, LV_PART_KNOB);
    lv_obj_add_event_cb(sl, brightness_changed, LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(sl, brightness_changed, LV_EVENT_RELEASED, NULL);

    tds3_w_tile(c, TDS3_IC_WATCH, "Time zone", sv_clock_zone_name(sv_clock_zone()),
                tz_page_open, NULL);

    tds3_w_tile(c, TDS3_IC_POLICE, "Guard Dog",
                tds3_sentinel_armed() ? "armed" : "disarmed",
                guard_open_cb, NULL);

    tds3_w_tile(c, TDS3_IC_SCAN, "Scan",
                sv_radio_scanning() ? "on" : "off", scan_page_open, NULL);

    tds3_w_tile(c, TDS3_IC_READER, "What it looks for",
                "categories, evidence, limits", catalog_open_cb, NULL);
    tds3_w_tile(c, TDS3_IC_ALERT, "Clear detections",
                "start the list over", clear_detections_cb, NULL);
    tds3_w_tile(c, TDS3_IC_TABS, "Quick access shortcuts",
                "pick what the corner button offers", quick_edit_open, NULL);
    tds3_w_tile(c, TDS3_IC_CHIP, "Device health", "radio, memory, power",
                health_page_open, NULL);
    tds3_w_tile(c, TDS3_IC_ROUTER, "WebAP", "phone view + control",
                ap_page_open, NULL);
    tds3_w_tile(c, TDS3_IC_DOWNLOAD, "Firmware",
                tds3_ota_pending_verify() ? "on trial - confirm it"
                                          : tds3_ota_running_version(),
                firmware_page_open, NULL);
    tds3_w_tile(c, TDS3_IC_HOME, "Credits", "who built this", credits_open, NULL);

    lv_obj_t *note = tds3_w_label(c);
    lv_obj_set_style_text_color(note, COL_MUTED, 0);
    lv_label_set_text(note, "Back is the button at the bottom right. Hold it "
                            "for home.");
}

static void firmware_confirm(lv_event_t *e)
{
    (void)e;
    tds3_ota_confirm();
    tds3_ui_set_status("Firmware confirmed");
    tds3_nav_back();
}

static void firmware_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Firmware");
    char v[40];

    lv_obj_t *card = tds3_w_card(c, "Running", TDS3_IC_CHIP);
    tds3_w_row(card, "version", tds3_ota_running_version(), COL_TEXT);
    tds3_w_row(card, "slot", tds3_ota_running_label(), COL_TEXT);
    snprintf(v, sizeof(v), "%u KB", (unsigned)(tds3_ota_slot_size() / 1024));
    tds3_w_row(card, "slot size", v, COL_TEXT);

    if (tds3_ota_pending_verify()) {
        tds3_w_row(card, "state", "on trial", COL_BAD);
        note_muted(card,
                   "This image has not been confirmed. If the device restarts "
                   "before it is, the previous firmware comes back. Confirm it "
                   "if everything here works.");
        tds3_w_button(c, "Confirm this firmware", COL_ACCENT,
                      firmware_confirm, NULL);
    } else {
        tds3_w_row(card, "state", "confirmed", COL_GOOD);
    }

    lv_obj_t *how = tds3_w_card(c, "Updating", TDS3_IC_DOWNLOAD);
    note_muted(how, "Start WebAP, join from a phone, and send the .bin from "
                    "its Firmware card. It goes to the spare slot.");
    note_muted(how, "Settings, themes, shortcuts and your layout are kept. "
                    "Only a full wipe clears them.");
}

static void settings_page_open(lv_event_t *e)
{
    (void)e;
    settings_page_open_now();
}

static lv_obj_t *s_ap_box;
static lv_timer_t *s_ap_timer;
static int s_ap_shown_clients = -1;

static void ap_page_gone(lv_event_t *e)
{
    (void)e;
    s_ap_box = NULL;
    s_ap_shown_clients = -1;
    if (s_ap_timer) {
        lv_timer_delete(s_ap_timer);
        s_ap_timer = NULL;
    }
}

static void ap_build(void);

static void ap_paused_popup(void *arg)
{
    (void)arg;
    lv_obj_t *body = tds3_popup_open("Scanning paused");
    tds3_popup_note(body,
        "Scanning is paused while the WebAP is on, so the access point has "
        "the radio to itself. When you turn the WebAP off, press Start on "
        "home to scan again.");
}

static void ap_toggle(lv_event_t *e)
{
    (void)e;
    bool started = false;
    if (tds3_webap_running()) {
        tds3_webap_stop();
    } else if (tds3_webap_start() != ESP_OK) {
        ESP_LOGE(TAG, "webap failed to start");
    } else {
        started = true;
    }
    s_ap_shown_clients = -1;
    lv_async_call((lv_async_cb_t)ap_build, NULL);
    if (started) {
        lv_async_call(ap_paused_popup, NULL);
    }
}

static void ap_tick(lv_timer_t *t)
{
    (void)t;
    if (s_ap_box && tds3_webap_running() &&
        tds3_webap_clients() != s_ap_shown_clients) {
        ap_build();
    }
}

static void ap_field(lv_obj_t *card, const char *key, const char *value,
                     lv_color_t col)
{
    lv_obj_t *k = tds3_w_label(card);
    lv_label_set_text(k, key);
    lv_obj_set_style_text_color(k, COL_MUTED, 0);
    lv_obj_set_style_text_font(k, &lv_font_montserrat_10, 0);

    lv_obj_t *v = tds3_w_label(card);
    lv_label_set_text(v, value);
    lv_obj_set_style_text_color(v, col, 0);
    tds3_w_fit(v, TDS3_ROW_W);
    lv_point_t sz;
    lv_text_get_size(&sz, value, &lv_font_montserrat_10, 0, 0, LV_COORD_MAX,
                     LV_TEXT_FLAG_NONE);
    if (sz.x > TDS3_ROW_W) {
        lv_obj_set_style_text_font(v, &lv_font_montserrat_12, 0);
        lv_label_set_long_mode(v, LV_LABEL_LONG_WRAP);
        lv_obj_set_height(v, LV_SIZE_CONTENT);
    }
}

static void ap_build(void)
{
    if (!s_ap_box) {
        return;
    }
    lv_obj_clean(s_ap_box);

    if (!tds3_webap_running()) {
        lv_obj_t *l = tds3_w_label(s_ap_box);
        lv_obj_set_style_text_color(l, COL_MUTED, 0);
        lv_label_set_text(l, "Off. Starting it puts a Wi-Fi network on the air.");
        tds3_w_button(s_ap_box, "Start WebAP", COL_ACCENT, ap_toggle, NULL);
        return;
    }

    const int clients = tds3_webap_clients();
    s_ap_shown_clients = clients;

    char payload[80];
    if (clients > 0) {
        snprintf(payload, sizeof(payload), "http://192.168.4.1/");
    } else {
        snprintf(payload, sizeof(payload), "WIFI:T:WPA;S:%s;P:%s;;",
                 tds3_webap_ssid(), tds3_webap_pass());
    }

    lv_obj_t *card = tds3_w_card(s_ap_box, clients ? "Open in browser" : "Join",
                                 TDS3_IC_ROUTER);
    lv_obj_t *qr = tds3_qr_create(card, payload, 148);
    if (!qr) {
        lv_obj_t *l = tds3_w_label(card);
        lv_label_set_text(l, payload);
    }

    ap_field(card, "network", tds3_webap_ssid(), COL_TEXT);
    ap_field(card, "passphrase", tds3_webap_pass(), COL_TEXT);
    if (clients > 0) {
        char j[40];
        snprintf(j, sizeof(j), "%d joined - 192.168.4.1", clients);
        ap_field(card, "open in browser", j, COL_GOOD);
    }

    tds3_w_button(s_ap_box, "Stop WebAP", COL_BAD, ap_toggle, NULL);
}

static void ap_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("WebAP");
    lv_obj_add_event_cb(lv_obj_get_parent(c), ap_page_gone, LV_EVENT_DELETE, NULL);

    s_ap_box = lv_obj_create(c);
    lv_obj_set_width(s_ap_box, lv_pct(100));
    lv_obj_set_height(s_ap_box, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(s_ap_box, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_ap_box, 0, 0);
    lv_obj_set_style_pad_all(s_ap_box, 0, 0);
    lv_obj_set_style_pad_row(s_ap_box, 8, 0);
    lv_obj_remove_flag(s_ap_box, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(s_ap_box, LV_FLEX_FLOW_COLUMN);

    ap_build();
    s_ap_timer = lv_timer_create(ap_tick, 1000, NULL);
}

void tds3_ui_request_gps_restart(void)
{
    if (s_gps_restart_cb) {
        s_gps_restart_cb();
    }
}

void tds3_ui_apply_brightness(void)
{
    tds3_display_backlight(tds3_settings()->brightness);
}

static void credits_open(lv_event_t *e)
{
    (void)e;
    tds3_credits_open();
}

static lv_obj_t *s_fab;

static bool s_fab_forced_hidden;
static bool s_fab_auto_hidden;

typedef void (*quick_open_fn)(void);

static void q_home(void)     { tds3_nav_home_reset(); }
static void q_summary(void)  { tds3_summary_page_open(); }
static void q_wifi(void)     { tds3_devices_wifi_open(); }
static void q_ble(void)      { tds3_devices_ble_open(); }
static void q_chan(void)     { tds3_devices_channels_open(); }
static void q_clusters(void) { tds3_devices_clusters_open(); }
static void q_privacy(void)  { tds3_devices_privacy_open(); }
static void q_compare(void)  { tds3_devices_compare_open(); }
static void q_data(void)     { tds3_devices_menu_open(); }
static void q_scan(void)     { scan_page_open(NULL); }
static void q_gps(void)      { gps_page_open(NULL); }
static void q_webap(void)    { ap_page_open(NULL); }
static void q_health(void)   { health_page_open(NULL); }
static void q_settings(void) { settings_page_open_now(); }
static void q_trackers(void) { tds3_devices_trackers_open(); }
static void q_drones(void)   { tds3_devices_drones_open(); }
static void q_alerts(void)   { tds3_devices_alerts_open(); }
static void q_guard(void)    { tds3_guard_open(); }
static void q_watch(void)    { sv_ui_detections_open(0); }

typedef struct {
    tds3_icon_id_t icon;
    const char    *label;

    const char    *sub;
    quick_open_fn  open;
} quick_dest_t;

#define QUICK_COUNT 19

static const quick_dest_t k_quick[QUICK_COUNT] = {
    { TDS3_IC_HOME,    "Home",           "the main screen",          q_home },
    { TDS3_IC_TABS,    "RF Env Summary", "your blocks and tabs",     q_summary },
    { TDS3_IC_WIFI,    "Wi-Fi",          NULL,                       q_wifi },
    { TDS3_IC_BLE,     "BLE",            NULL,                       q_ble },
    { TDS3_IC_SIGNAL,  "Channels",       NULL,                       q_chan },
    { TDS3_IC_CHAIN,   "Clusters",       "grouped networks",         q_clusters },
    { TDS3_IC_PRIVACY, "Privacy",        "what devices leak",        q_privacy },
    { TDS3_IC_ROTATE,  "Compare scans",  NULL,                       q_compare },
    { TDS3_IC_TABS,    "All data views", "every tab in one list",    q_data },
    { TDS3_IC_SCAN,    "Scan",           "sweep 2.4 GHz + BLE",      q_scan },
    { TDS3_IC_RADIO,   "GPS",            "fix, satellites, restart", q_gps },
    { TDS3_IC_ROUTER,  "WebAP",          NULL,                       q_webap },
    { TDS3_IC_CHIP,    "Device health",  "link, memory, power",      q_health },
    { TDS3_IC_GEAR,    "Settings",       "theme, brightness, more",  q_settings },
    { TDS3_IC_TRACKER, "Trackers",       NULL,                       q_trackers },
    { TDS3_IC_DRONE,   "Drones",         NULL,                       q_drones },
    { TDS3_IC_ALERT,   "Alerts",         NULL,                       q_alerts },
    { TDS3_IC_POLICE,  "Guard Dog",      NULL,                       q_guard },
    { TDS3_IC_CAMERA,  "Detections",     NULL,                       q_watch },
};

static const char *quick_sub(int i, char *buf, size_t n)
{
    if (k_quick[i].sub) {
        return k_quick[i].sub;
    }

    tds3_counts_t c;
    tds3_model_counts(&c);

    switch (i) {
    case 2:  snprintf(buf, n, "%u seen", (unsigned)c.aps);            break;
    case 3:  snprintf(buf, n, "%u seen", (unsigned)c.bles);           break;
    case 4:  snprintf(buf, n, "%u in use", (unsigned)c.channels_used); break;
    case 7:  snprintf(buf, n, "%u scans", (unsigned)c.sessions);      break;
    case 11: snprintf(buf, n, "%s", tds3_webap_running()
                                        ? "on - scan to join"
                                        : "phone view + control");    break;
    case 14: snprintf(buf, n, "%u seen", (unsigned)c.trackers);       break;
    case 15: snprintf(buf, n, "%u seen", (unsigned)c.drones);         break;
    case 16: snprintf(buf, n, "%u flagged", (unsigned)c.flagged);     break;
    case 17: snprintf(buf, n, "%s, %d hit%s",
                      tds3_sentinel_armed() ? "armed" : "disarmed",
                      tds3_sentinel_hit_count(),
                      tds3_sentinel_hit_count() == 1 ? "" : "s");     break;
    case 18: {
        sv_counts_t sc;
        sv_detect_counts_in(&sc, 0, SV_SCOPE_SESSION);
        snprintf(buf, n, "%u here, %u seen", (unsigned)sc.active,
                 (unsigned)sc.total);
        break;
    }
    default: buf[0] = '\0';                                           break;
    }
    return buf;
}

static uint16_t quick_mask(void)
{
    const uint16_t m = tds3_settings()->quick_mask;
    return m ? m : (uint16_t)TDS3_QUICK_DEFAULT;
}

static void quick_row(lv_obj_t *parent, int i)
{
    const tds3_theme_t *th = tds3_theme();
    char subbuf[24];
    const char *sub = quick_sub(i, subbuf, sizeof(subbuf));

    const int32_t row_w = TDS3_LCD_H_RES - 24 - 12 - 8;
    const int32_t text_x = TDS3_ICON_SIZE + 6;
    const int32_t text_w = row_w - text_x;

    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_width(b, lv_pct(100));

    lv_obj_set_height(b, 44);
    lv_obj_set_style_bg_color(b, tds3_col(th->panel_alt), 0);
    lv_obj_set_style_bg_color(b, tds3_col(th->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(b, 8, 0);
    lv_obj_set_style_border_width(b, 1, 0);
    lv_obj_set_style_border_color(b, tds3_col(th->border2), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_set_style_pad_all(b, 4, 0);
    lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(b, quick_item_clicked, LV_EVENT_CLICKED,
                        (void *)(intptr_t)i);

    lv_obj_t *ic = tds3_w_icon(b, k_quick[i].icon, tds3_col(th->accent2));
    if (ic) {
        lv_obj_align(ic, LV_ALIGN_LEFT_MID, 2, 0);
    }

    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, k_quick[i].label);
    lv_obj_set_style_text_color(l, tds3_col(th->text), 0);
    tds3_w_fit(l, text_w);
    lv_obj_align(l, LV_ALIGN_LEFT_MID, text_x, sub && sub[0] ? -9 : 0);

    if (sub && sub[0]) {
        lv_obj_t *sl = lv_label_create(b);
        lv_label_set_text(sl, sub);
        lv_obj_set_style_text_color(sl, tds3_col(th->muted), 0);
        tds3_w_fit(sl, text_w);
        lv_obj_align(sl, LV_ALIGN_LEFT_MID, text_x, 9);
    }
}

static void quick_item_clicked(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= QUICK_COUNT) {
        return;
    }

    tds3_popup_close();
    k_quick[i].open();
}

static void quick_edit_clicked(lv_event_t *e)
{
    (void)e;
    tds3_popup_close();
    quick_edit_open_now();
}

void tds3_ui_quick_open(void)
{
    lv_obj_t *m = tds3_popup_menu();
    const uint16_t mask = quick_mask();

    for (int i = 0; i < QUICK_COUNT; i++) {
        if (mask & (1u << i)) {
            quick_row(m, i);
        }
    }

    const tds3_theme_t *th = tds3_theme();
    lv_obj_t *ed = lv_button_create(m);
    lv_obj_set_width(ed, lv_pct(100));
    lv_obj_set_height(ed, 30);
    lv_obj_set_style_bg_opa(ed, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(ed, 1, 0);
    lv_obj_set_style_border_color(ed, tds3_col(th->border2), 0);
    lv_obj_set_style_border_side(ed, LV_BORDER_SIDE_TOP, 0);
    lv_obj_set_style_radius(ed, 0, 0);
    lv_obj_set_style_shadow_width(ed, 0, 0);
    lv_obj_add_event_cb(ed, quick_edit_clicked, LV_EVENT_CLICKED, NULL);

    lv_obj_t *el = lv_label_create(ed);
    lv_label_set_text(el, "Edit this list");
    lv_obj_set_style_text_color(el, tds3_col(th->muted), 0);
    lv_obj_set_style_text_font(el, &lv_font_montserrat_12, 0);
    lv_obj_center(el);
}

static void quick_menu_open(lv_event_t *e)
{
    (void)e;
    tds3_ui_quick_open();
}

static void quick_check_changed(lv_event_t *e)
{
    lv_obj_t *cb = lv_event_get_target(e);
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    const bool on = lv_obj_has_state(cb, LV_STATE_CHECKED);

    uint16_t m = tds3_settings()->quick_mask;
    if (!m) {
        m = (uint16_t)TDS3_QUICK_DEFAULT;
    }

    if (on) {
        m |= (uint16_t)(1u << i);
    } else {

        const uint16_t next = (uint16_t)(m & ~(1u << i));
        if (!next) {
            lv_obj_add_state(cb, LV_STATE_CHECKED);
            tds3_ui_set_status("Keep at least one shortcut");
            return;
        }
        m = next;
    }

    tds3_settings()->quick_mask = m;
    tds3_settings_save();
}

static void quick_edit_open_now(void)
{
    const tds3_theme_t *th = tds3_theme();
    lv_obj_t *c = tds3_nav_open("Quick access");
    const uint16_t mask = quick_mask();

    lv_obj_t *intro = tds3_w_label(c);
    lv_obj_set_style_text_color(intro, COL_MUTED, 0);
    lv_label_set_text(intro,
                      "Tick what the corner button offers. They appear in the "
                      "order below.");

    char subbuf[24];
    for (int i = 0; i < QUICK_COUNT; i++) {
        lv_obj_t *cb = lv_checkbox_create(c);
        lv_checkbox_set_text(cb, k_quick[i].label);
        lv_obj_set_style_text_color(cb, tds3_col(th->text), 0);
        lv_obj_set_style_bg_color(cb, tds3_col(th->panel_alt), LV_PART_INDICATOR);
        lv_obj_set_style_border_color(cb, tds3_col(th->border), LV_PART_INDICATOR);
        lv_obj_set_style_border_width(cb, 2, LV_PART_INDICATOR);
        lv_obj_set_style_bg_color(cb, tds3_col(th->accent),
                                  LV_PART_INDICATOR | LV_STATE_CHECKED);

        lv_obj_set_style_pad_all(cb, 6, LV_PART_INDICATOR);
        if (mask & (1u << i)) {
            lv_obj_add_state(cb, LV_STATE_CHECKED);
        }
        lv_obj_add_event_cb(cb, quick_check_changed, LV_EVENT_VALUE_CHANGED,
                            (void *)(intptr_t)i);

        const char *sub = quick_sub(i, subbuf, sizeof(subbuf));
        if (sub && sub[0]) {
            lv_obj_t *sl = lv_label_create(c);
            lv_label_set_text(sl, sub);
            lv_obj_set_style_text_color(sl, COL_MUTED, 0);
            lv_obj_set_style_text_font(sl, &lv_font_montserrat_12, 0);
            lv_obj_set_width(sl, lv_pct(100));
            lv_label_set_long_mode(sl, LV_LABEL_LONG_WRAP);
        }
    }
}

static void quick_edit_open(lv_event_t *e)
{
    (void)e;
    quick_edit_open_now();
}

static void fab_apply(void)
{
    if (!s_fab) {
        return;
    }
    if (s_fab_forced_hidden || s_fab_auto_hidden) {
        lv_obj_add_flag(s_fab, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_remove_flag(s_fab, LV_OBJ_FLAG_HIDDEN);
    }
}

static void fab_create(void)
{
    if (s_fab) {
        return;
    }
    const tds3_theme_t *th = tds3_theme();

    s_fab = lv_button_create(lv_layer_top());
    lv_obj_set_size(s_fab, 54, 54);
    lv_obj_align(s_fab, LV_ALIGN_BOTTOM_RIGHT, -8, -8);
    lv_obj_set_style_radius(s_fab, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_bg_color(s_fab, tds3_col(th->accent), 0);
    lv_obj_set_style_border_width(s_fab, 2, 0);
    lv_obj_set_style_border_color(s_fab, tds3_col(th->border), 0);
    lv_obj_set_style_shadow_color(s_fab, tds3_col(th->shadow), 0);
    lv_obj_set_style_shadow_width(s_fab, 3, 0);
    lv_obj_set_style_shadow_offset_x(s_fab, 3, 0);
    lv_obj_set_style_shadow_offset_y(s_fab, 3, 0);
    lv_obj_set_style_shadow_opa(s_fab, LV_OPA_COVER, 0);
    lv_obj_add_event_cb(s_fab, quick_menu_open, LV_EVENT_CLICKED, NULL);

    lv_obj_add_event_cb(s_fab, quick_edit_clicked, LV_EVENT_LONG_PRESSED, NULL);

    lv_obj_t *ic = tds3_w_icon(s_fab, TDS3_IC_TABS, tds3_col(th->on_accent));
    if (ic) {
        lv_obj_center(ic);
    }
    fab_apply();
}

void tds3_ui_fab_show(bool visible)
{
    s_fab_forced_hidden = !visible;
    fab_apply();
}

void tds3_ui_fab_auto(bool visible)
{
    s_fab_auto_hidden = !visible;
    fab_apply();
}

static void fab_rebuild(void)
{
    if (s_fab) {
        lv_obj_delete(s_fab);
        s_fab = NULL;
    }
    fab_create();
}

static void summary_open(lv_event_t *e)
{
    (void)e;
    tds3_summary_page_open();
}

static void data_open(lv_event_t *e)
{
    (void)e;
    tds3_devices_menu_open();
}

static void rfenv_gone(lv_event_t *e)
{
    (void)e;
    s_status = NULL;
    s_gps_dot = NULL;
    s_gps_state = NULL;
    s_gps_detail = NULL;
    s_session_tile = NULL;
    s_guard_tile = NULL;
}

static void rfenv_page_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *scr = tds3_nav_open("RF Environment");
    lv_obj_add_event_cb(lv_obj_get_parent(scr), rfenv_gone, LV_EVENT_DELETE, NULL);

    lv_obj_set_scroll_dir(scr, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(scr, LV_SCROLLBAR_MODE_AUTO);

    s_status = lv_label_create(scr);
    lv_label_set_text(s_status, s_status_text);
    lv_obj_set_style_text_color(s_status, COL_MUTED, 0);
    lv_label_set_long_mode(s_status, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_status, lv_pct(100));

    build_gps_card(scr);
    gps_card_render();

    s_session_tile = tds3_w_tile(scr, TDS3_IC_SCAN, "This session",
                                 s_session_sub, session_popup_open, NULL);
    session_tile_render();

    tds3_w_tile(scr, TDS3_IC_TABS, "RF Env Summary", "blocks, tabs, your layout",
                summary_open, NULL);
    tds3_w_tile(scr, TDS3_IC_WIFI, "Data", "Wi-Fi, BLE, clusters, privacy",
                data_open, NULL);
    s_guard_tile = tds3_w_tile(scr, TDS3_IC_POLICE, "Guard Dog", s_guard_sub,
                               guard_open_cb, NULL);
    guard_tile_render();

    tds3_w_tile(scr, TDS3_IC_SCAN, "Scan",
                sv_radio_scanning() ? "on - tap to stop" : "off - tap to start",
                scan_page_open, NULL);
    tds3_w_tile(scr, TDS3_IC_SIGNAL, "Walk", "log a sniff walk",
                stub_page_open, (void *)k_walk_page);
    tds3_w_tile(scr, TDS3_IC_HOME, "Environment", "known places, learn a new one",
                env_open_cb, NULL);

}

void tds3_ui_open_settings(void)
{
    settings_page_open_now();
}

void tds3_ui_open_theme(void)
{
    theme_page_open_now();
}

void tds3_ui_open_quickedit(void)
{
    quick_edit_open_now();
}

void tds3_ui_open_rfenv(void)
{
    rfenv_page_open(NULL);
}

enum { HOME_TAB_STATUS, HOME_TAB_RESULTS, HOME_TAB_MENU, HOME_TAB_LIFE, HOME_TABS };
static const char *const k_home_tab_name[HOME_TABS] = {
    "Status", "Hits", "Menu", "Last",
};
#define HOME_TAB_H 30
#define FAB_CLEAR_PX 6

static lv_obj_t *s_home_tab_btn[HOME_TABS];
static lv_obj_t *s_home_page[HOME_TABS];

static uint8_t s_home_tab;

static void home_fab(void)
{
    lv_obj_t *p = s_home_page[s_home_tab];
    if (p) {
        tds3_ui_fab_auto(lv_obj_get_scroll_bottom(p) > FAB_CLEAR_PX);
    }
}

static void home_menu_build(lv_obj_t *m)
{
    tds3_w_tile(m, TDS3_IC_CAMERA, "All detections",
                "this session: list, evidence, locate", detections_open_cb, NULL);
    tds3_w_tile(m, TDS3_IC_SIGNAL, "RF Environment",
                "every network and device", rfenv_page_open, NULL);
    tds3_w_tile(m, TDS3_IC_HOME, "Environment", "known places",
                env_open_cb, NULL);
    tds3_w_tile(m, TDS3_IC_ROUTER, "WebAP", "results on your phone",
                ap_page_open, NULL);
    tds3_w_tile(m, TDS3_IC_GEAR, "Settings", "theme, scanning, more",
                settings_page_open, NULL);
}

static void home_tab_show(uint8_t t)
{
    const tds3_theme_t *th = tds3_theme();
    if (t != s_home_tab || !lv_obj_get_child_count(s_home_page[t])) {
        if (s_home_tab != HOME_TAB_STATUS && s_home_page[s_home_tab]) {
            if (s_home_tab != HOME_TAB_MENU) {
                sv_ui_home_release();
            }
            lv_obj_clean(s_home_page[s_home_tab]);
        }
        lv_obj_t *p = s_home_page[t];
        if (p && !lv_obj_get_child_count(p)) {
            if (t == HOME_TAB_RESULTS) {
                sv_ui_home_results(p);
            } else if (t == HOME_TAB_LIFE) {
                sv_ui_home_last(p);
            } else if (t == HOME_TAB_MENU) {
                home_menu_build(p);
            }
        }
    }
    s_home_tab = t;
    for (int i = 0; i < HOME_TABS; i++) {
        const bool on = i == t;
        if (s_home_page[i]) {
            if (on) {
                lv_obj_remove_flag(s_home_page[i], LV_OBJ_FLAG_HIDDEN);
            } else {
                lv_obj_add_flag(s_home_page[i], LV_OBJ_FLAG_HIDDEN);
            }
        }
        lv_obj_t *b = s_home_tab_btn[i];
        if (!b) {
            continue;
        }
        lv_obj_set_style_bg_color(b, tds3_col(on ? th->accent : th->panel), 0);
        lv_obj_set_style_border_color(b, tds3_col(on ? th->accent : th->border2), 0);
        lv_obj_t *l = lv_obj_get_child(b, 0);
        if (l) {
            lv_obj_set_style_text_color(l, tds3_col(on ? th->on_accent : th->muted), 0);
        }
    }
    if (s_home_page[t]) {
        lv_obj_update_layout(s_home_page[t]);
    }
    home_fab();
}

static void home_tab_clicked(lv_event_t *e)
{
    home_tab_show((uint8_t)(uintptr_t)lv_event_get_user_data(e));
}

static void home_page_scrolled(lv_event_t *e)
{
    if (lv_event_get_target(e) == s_home_page[s_home_tab]) {
        home_fab();
    }
}

static void home_loaded(lv_event_t *e)
{
    (void)e;
    home_fab();
}

static void home_tabs_gone(lv_event_t *e)
{
    if (lv_event_get_target(e) != s_home) {
        return;
    }
    memset(s_home_tab_btn, 0, sizeof(s_home_tab_btn));
    memset(s_home_page, 0, sizeof(s_home_page));
}

static const lv_font_t *home_tab_font(int32_t w_each)
{
    static const lv_font_t *const k[] = { &lv_font_montserrat_12, &lv_font_montserrat_10 };
    for (size_t f = 0; f < sizeof(k) / sizeof(k[0]); f++) {
        bool fits = true;
        for (int i = 0; i < HOME_TABS && fits; i++) {
            lv_point_t sz;
            lv_text_get_size(&sz, k_home_tab_name[i], k[f], 0, 0, LV_COORD_MAX,
                             LV_TEXT_FLAG_NONE);
            fits = sz.x <= w_each;
        }
        if (fits) {
            return k[f];
        }
    }
    return &lv_font_montserrat_10;
}

static lv_obj_t *home_page(lv_obj_t *scr)
{
    lv_obj_t *p = lv_obj_create(scr);
    lv_obj_set_width(p, lv_pct(100));
    lv_obj_set_flex_grow(p, 1);
    lv_obj_set_style_bg_opa(p, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(p, 0, 0);
    lv_obj_set_style_radius(p, 0, 0);
    lv_obj_set_style_pad_all(p, 8, 0);
    lv_obj_set_style_pad_row(p, 8, 0);
    lv_obj_set_flex_flow(p, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_flex_align(p, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);

    lv_obj_set_scroll_dir(p, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(p, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_add_event_cb(p, home_page_scrolled, LV_EVENT_SCROLL, NULL);
    lv_obj_add_event_cb(p, home_page_scrolled, LV_EVENT_SCROLL_END, NULL);
    return p;
}

static void build_home(void)
{
    const tds3_theme_t *th = tds3_theme();
    lv_obj_t *scr = lv_obj_create(NULL);
    lv_obj_set_style_bg_color(scr, COL_BG, 0);
    lv_obj_set_style_border_width(scr, 0, 0);
    lv_obj_set_style_pad_all(scr, 0, 0);
    lv_obj_set_style_pad_top(scr, TDS3_STATUSBAR_H, 0);
    lv_obj_set_style_pad_row(scr, 0, 0);
    lv_obj_set_flex_flow(scr, LV_FLEX_FLOW_COLUMN);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_event_cb(scr, home_tabs_gone, LV_EVENT_DELETE, NULL);
    lv_obj_add_event_cb(scr, home_loaded, LV_EVENT_SCREEN_LOADED, NULL);

    lv_obj_t *bar = lv_obj_create(scr);
    lv_obj_set_size(bar, lv_pct(100), HOME_TAB_H + 4);
    lv_obj_set_style_bg_opa(bar, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(bar, 0, 0);
    lv_obj_set_style_radius(bar, 0, 0);
    lv_obj_set_style_pad_hor(bar, 2, 0);
    lv_obj_set_style_pad_top(bar, 4, 0);
    lv_obj_set_style_pad_bottom(bar, 0, 0);
    lv_obj_set_style_pad_column(bar, 2, 0);
    lv_obj_set_flex_flow(bar, LV_FLEX_FLOW_ROW);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);
    const int32_t w_each = (TDS3_LCD_H_RES - 4 - 2 * (HOME_TABS - 1)) / HOME_TABS - 4;
    const lv_font_t *font = home_tab_font(w_each);
    for (int i = 0; i < HOME_TABS; i++) {
        lv_obj_t *b = lv_button_create(bar);
        lv_obj_set_height(b, HOME_TAB_H);
        lv_obj_set_flex_grow(b, 1);
        lv_obj_set_style_radius(b, 6, 0);
        lv_obj_set_style_border_width(b, 2, 0);
        lv_obj_set_style_shadow_width(b, 0, 0);
        lv_obj_set_style_pad_all(b, 0, 0);
        lv_obj_set_style_bg_color(b, tds3_col(th->panel_alt), LV_STATE_PRESSED);
        lv_obj_add_event_cb(b, home_tab_clicked, LV_EVENT_CLICKED, (void *)(uintptr_t)i);
        lv_obj_t *l = lv_label_create(b);
        lv_label_set_text(l, k_home_tab_name[i]);
        lv_obj_set_style_text_font(l, font, 0);
        lv_obj_center(l);
        s_home_tab_btn[i] = b;
    }

    for (int i = 0; i < HOME_TABS; i++) {
        s_home_page[i] = home_page(scr);
    }

    sv_ui_home(s_home_page[HOME_TAB_STATUS]);

    lv_obj_t *old = s_home;
    s_home = scr;

    const uint8_t want = s_home_tab < HOME_TABS ? s_home_tab : HOME_TAB_STATUS;
    s_home_tab = HOME_TAB_STATUS;
    if (old) {
        sv_ui_home_release();
    }
    home_tab_show(want);
    if (old) {

        tds3_nav_replace_home(scr);
    } else {
        lv_screen_load(scr);
        tds3_nav_set_home(scr);
    }
}

esp_err_t tds3_ui_init(void)
{
    lvgl_port_cfg_t port_cfg = ESP_LVGL_PORT_INIT_CONFIG();

    port_cfg.task_affinity = 1;
    ESP_RETURN_ON_ERROR(lvgl_port_init(&port_cfg), TAG, "lvgl port");

    const lvgl_port_display_cfg_t disp_cfg = {
        .io_handle = tds3_display_io(),
        .panel_handle = tds3_display_panel(),
        .buffer_size = TDS3_LCD_H_RES * UI_BUF_LINES,
        .double_buffer = true,
        .hres = TDS3_LCD_H_RES,
        .vres = TDS3_LCD_V_RES,
        .monochrome = false,
        .color_format = LV_COLOR_FORMAT_RGB565,
        .rotation = {
            .swap_xy = false,
            .mirror_x = false,
            .mirror_y = false,
        },
        .flags = {

            .swap_bytes = false,
            .buff_dma = true,
            .buff_spiram = false,
        },
    };
    lv_display_t *disp = lvgl_port_add_disp(&disp_cfg);
    ESP_RETURN_ON_FALSE(disp, ESP_FAIL, TAG, "add disp");

    esp_lcd_touch_handle_t tp = tds3_touch_handle();
    if (tp) {
        const lvgl_port_touch_cfg_t touch_cfg = {
            .disp = disp,
            .handle = tp,
        };
        ESP_RETURN_ON_FALSE(lvgl_port_add_touch(&touch_cfg), ESP_FAIL, TAG, "add touch");
    } else {

        ESP_LOGW(TAG, "no touch handle; UI is display + back button only");
    }

    if (lvgl_port_lock(0)) {

        tds3_sprites_init();
        build_home();
        fab_create();
        tds3_statusbar_init();

        tds3_sleep_init();

        tds3_scantimer_init();

        sv_ui_init();

        const esp_err_t nerr = tds3_nav_init();
        lvgl_port_unlock();
        if (nerr != ESP_OK) {

            ESP_LOGE(TAG, "back button unavailable: %s", esp_err_to_name(nerr));
        }
    }

    ESP_LOGI(TAG, "LVGL up: %dx%d, %d-line partial buffers, internal DMA RAM",
             TDS3_LCD_H_RES, TDS3_LCD_V_RES, UI_BUF_LINES);
    return ESP_OK;
}

void tds3_ui_set_gps(tds3_gps_state_t state, uint8_t sats, uint16_t hdop_e2,
                     int32_t lat_e7, int32_t lon_e7)
{
    s_gps.state = state;
    s_gps.sats = sats;
    s_gps.hdop_e2 = hdop_e2;
    s_gps.lat_e7 = lat_e7;
    s_gps.lon_e7 = lon_e7;
    s_gps.seen = true;

    if (lvgl_port_lock(0)) {
        gps_card_render();
        lvgl_port_unlock();
    }
}

void tds3_ui_set_gps_detail(uint8_t quality, uint8_t sats, uint16_t hdop_e2,
                            int32_t alt_cm, uint32_t age_ms, uint8_t valid)
{
    s_gps.quality = quality;
    s_gps.sats = sats;
    s_gps.hdop_e2 = hdop_e2;
    s_gps.alt_cm = alt_cm;
    s_gps.age_ms = age_ms;
    s_gps.valid = valid;

    if (lvgl_port_lock(0)) {
        gps_page_refresh();
        lvgl_port_unlock();
    }
}

void tds3_ui_set_health(const tds3_health_t *h)
{
    if (!h) {
        return;
    }
    s_health = *h;
    if (lvgl_port_lock(0)) {
        health_refresh();
        session_tile_render();
        guard_tile_render();
        lvgl_port_unlock();
    }
}

const tds3_health_t *tds3_ui_health(void)
{
    return &s_health;
}

void tds3_ui_gps_snapshot(tds3_gps_snap_t *out)
{
    if (out) {
        *out = s_gps;
    }
}

void tds3_ui_set_gps_restart_cb(tds3_ui_gps_restart_fn fn)
{
    s_gps_restart_cb = fn;
}

void tds3_ui_set_status(const char *text)
{
    if (!text) {
        return;
    }

    snprintf(s_status_text, sizeof(s_status_text), "%s", text);

    if (!s_status) {
        return;
    }
    if (lvgl_port_lock(0)) {
        lv_label_set_text(s_status, s_status_text);
        lvgl_port_unlock();
    }
}

#ifndef TDS3_NAV_SELFTEST
#define TDS3_NAV_SELFTEST 0
#endif

#if TDS3_NAV_SELFTEST

static int collect(lv_obj_t *obj, lv_obj_t **out, int max, int n)
{
    for (uint32_t i = 0; i < lv_obj_get_child_count(obj) && n < max; i++) {
        lv_obj_t *ch = lv_obj_get_child(obj, i);
        if (lv_obj_check_type(ch, &lv_button_class)) {
            out[n++] = ch;
        }
        n = collect(ch, out, max, n);
    }
    return n;
}

static void click_nth(int idx)
{
    lv_obj_t *btns[48];
    lv_obj_t *scr = lv_screen_active();
    int n = 0;

    for (uint32_t i = 1; i < lv_obj_get_child_count(scr) && n < 48; i++) {
        lv_obj_t *ch = lv_obj_get_child(scr, i);
        if (lv_obj_check_type(ch, &lv_button_class)) {
            btns[n++] = ch;
        }
        n = collect(ch, btns, 48, n);
    }
    if (idx < 0 || idx >= n) {
        ESP_LOGW(TAG, "navtest: wanted button %d of %d - skipping", idx, n);
        return;
    }
    ESP_LOGW(TAG, "navtest: clicking button %d of %d", idx, n);
    lv_obj_send_event(btns[idx], LV_EVENT_CLICKED, NULL);
}

static int fitcheck(lv_obj_t *obj, int depth)
{
    int bad = 0;
    lv_area_t pa;
    lv_obj_get_content_coords(obj, &pa);

    const bool scroll_v = lv_obj_has_flag(obj, LV_OBJ_FLAG_SCROLLABLE) &&
                          (lv_obj_get_scroll_dir(obj) & LV_DIR_VER);
    const bool scroll_h = lv_obj_has_flag(obj, LV_OBJ_FLAG_SCROLLABLE) &&
                          (lv_obj_get_scroll_dir(obj) & LV_DIR_HOR);

    for (uint32_t i = 0; i < lv_obj_get_child_count(obj); i++) {
        lv_obj_t *ch = lv_obj_get_child(obj, i);
        lv_area_t ca;
        lv_obj_get_coords(ch, &ca);

        const int over_r = ca.x2 - pa.x2;
        const int over_b = ca.y2 - pa.y2;

        if ((!scroll_h && over_r > 0) || (!scroll_v && over_b > 0)) {
            const char *what = lv_obj_check_type(ch, &lv_label_class)
                                   ? lv_label_get_text(ch) : "(obj)";
            ESP_LOGE(TAG, "FIT d%d: %s overflows by %d right / %d bottom",
                     depth, what, over_r > 0 ? over_r : 0, over_b > 0 ? over_b : 0);
            bad++;
        }
        bad += fitcheck(ch, depth + 1);
    }
    return bad;
}

static void navtest_step(lv_timer_t *t)
{
    static int step;
    const uint32_t heap = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);

    ESP_LOGW(TAG, "navtest step %d: depth %d, heap %lu B",
             step, tds3_nav_depth(), (unsigned long)heap);

    lv_obj_update_layout(lv_screen_active());
    const int bad = fitcheck(lv_screen_active(), 0);
    if (bad) {
        ESP_LOGE(TAG, "navtest: %d overflow%s on this screen",
                 bad, bad == 1 ? "" : "s");
    }

    switch (step) {
    case 0: settings_page_open_now(); break;
    case 1: theme_page_open_now(); break;
    case 2: lv_async_call(theme_apply_async,
                          (void *)(intptr_t)TDS3_THEME_MIDNIGHT); break;
    case 3: tds3_nav_back(); break;
    case 4: health_page_open(NULL); break;
    case 5: tds3_nav_home_reset(); break;
    case 6: scan_page_open(NULL); break;
    case 7: gps_page_open(NULL); break;
    case 8: tds3_nav_back(); break;
    case 9: tds3_nav_back(); break;

    case 10: tds3_devices_menu_open(); break;
    case 11: tds3_devices_wifi_open(); break;
    case 12: tds3_devices_ble_open(); break;
    case 13: tds3_nav_home_reset(); break;
    case 14: tds3_devices_clusters_open(); break;
    case 15: tds3_devices_privacy_open(); break;
    case 16: tds3_nav_home_reset(); break;
    case 17: quick_menu_open(NULL); break;
    case 18: tds3_nav_home_reset(); break;
    case 19: tds3_summary_page_open(); break;
    case 20: tds3_summary_customize_open(); break;
    case 21: click_nth(0); break;
    case 22: click_nth(0); break;
    case 23: click_nth(0); break;
    case 24: click_nth(1); break;
    case 25: tds3_nav_home_reset(); break;
    case 26: tds3_summary_page_open(); break;

    case 27: lv_async_call(theme_apply_async,
                           (void *)(intptr_t)TDS3_THEME_LIGHT); break;
    case 28: tds3_nav_home_reset(); break;
    case 29: ap_page_open(NULL); break;
    case 30: click_nth(0); break;
    case 31: tds3_nav_home_reset(); break;
    case 32: tds3_credits_open(); break;
    default:
        ESP_LOGW(TAG, "navtest done: depth %d, heap %lu B",
                 tds3_nav_depth(), (unsigned long)heap);
        lv_timer_delete(t);
        return;
    }
    step++;
}

void tds3_ui_navtest(void)
{
    if (lvgl_port_lock(0)) {
        lv_timer_create(navtest_step, 1500, NULL);
        lvgl_port_unlock();
    }
}
#endif
