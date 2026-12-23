#include "sv_ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sv_classify.h"
#include "sv_clock.h"
#include "tds3_eui.h"
#include "tds3_statusbar.h"
#include "sv_detect.h"
#include "sv_motion.h"
#include "sv_env.h"
#include "sv_radio.h"
#include "sv_seg.h"
#include "sv_sess.h"
#include "sv_sleepui.h"
#include "tds3_icons.h"
#include "tds3_nav.h"
#include "tds3_pins.h"
#include "tds3_popup.h"
#include "tds3_sleep.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

#include "esp_attr.h"
#include "esp_lvgl_port.h"
#include "esp_timer.h"

#define TH tds3_theme()

EXT_RAM_BSS_ATTR static sv_hit_t s_rows[SV_HITS_MAX];

static lv_color_t conf_col(uint8_t conf)
{
    if (!conf) {
        return tds3_col(TH->good);
    }
    switch (sv_conf_bucket(conf)) {
    case SV_CONF_CONFIRMED: return tds3_col(TH->bad);
    case SV_CONF_LIKELY:    return tds3_col(TH->caution);
    default:                return tds3_col(TH->warn);
    }
}

static tds3_icon_id_t cat_icon(uint8_t cat)
{
    switch (cat) {
    case SV_CAT_ALPR:    return TDS3_IC_CAR;
    case SV_CAT_AUDIO:   return TDS3_IC_AUDIO;
    case SV_CAT_BODYCAM: return TDS3_IC_RESPONDER;
    case SV_CAT_FLEET:   return TDS3_IC_POLICE;
    case SV_CAT_WEAPON:  return TDS3_IC_ALERT;
    case SV_CAT_CCTV:    return TDS3_IC_CAMERA;
    case SV_CAT_HOMECAM: return TDS3_IC_HOME;
    case SV_CAT_HIDDEN:  return TDS3_IC_PRIVACY;
    case SV_CAT_DASHCAM: return TDS3_IC_CAR;
    case SV_CAT_GLASSES: return TDS3_IC_WATCH;
    case SV_CAT_DRONE:   return TDS3_IC_DRONE;
    case SV_CAT_TRACKER: return TDS3_IC_TRACKER;
    case SV_CAT_LAW:     return TDS3_IC_POLICE;
    case SV_CAT_BEACON:  return TDS3_IC_BLE;
    default:             return TDS3_IC_SIGNAL;
    }
}

static void ago(char *buf, size_t n, uint32_t last_s)
{
    const uint32_t now = (uint32_t)(esp_timer_get_time() / 1000000);
    const uint32_t d = now >= last_s ? now - last_s : 0;
    if (d < 60) {
        snprintf(buf, n, "%lus ago", (unsigned long)d);
    } else if (d < 3600) {
        snprintf(buf, n, "%lum ago", (unsigned long)(d / 60));
    } else {
        snprintf(buf, n, "%luh ago", (unsigned long)(d / 3600));
    }
}

static bool clock_str(char *buf, size_t n, uint32_t utc, bool date)
{
    return sv_clock_fmt(buf, n, utc, date);
}

static const char *gps_word(tds3_gps_state_t s)
{
    return s == TDS3_GPS_FIX       ? "GPS: locked"
         : s == TDS3_GPS_SEARCHING ? "GPS: searching"
         : s == TDS3_GPS_SILENT    ? "GPS: lost"
                                   : "GPS: missing";
}

static void mac_str(char *buf, size_t n, const uint8_t m[6])
{
    snprintf(buf, n, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3],
             m[4], m[5]);
}

static void one_line(lv_obj_t *l)
{
    lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    lv_obj_set_height(l, lv_font_get_line_height(lv_obj_get_style_text_font(l, 0)));
}

static void place_title(char *b, size_t n)
{

    sv_motion_info_t mi;
    sv_motion_get(&mi);
    if (mi.state == SV_MOTION_WALKING) {
        snprintf(b, n, "WALKING  %lu.%lu km", (unsigned long)(mi.trip_m / 1000),
                 (unsigned long)(mi.trip_m % 1000 / 100));
        return;
    }
    if (mi.state == SV_MOTION_DRIVING) {
        snprintf(b, n, "DRIVING  %u km/h", (unsigned)(mi.speed_dms * 36u / 100u));
        return;
    }
    sv_env_status_t es;
    sv_env_entry_t pe;
    bool have = false;
    sv_radio_env_lock();
    sv_env_status(&es);
    if (es.cur >= 0) {
        have = sv_env_get(es.cur, &pe);
    }
    sv_radio_env_unlock();

    seg_now_t sn;
    sv_seg_now(&sn);
    if (sn.kind == SEG_VISIT && sn.env_id) {
        if (sn.env_name[0]) {
            snprintf(b, n, "%s", sn.env_name);
        } else if (have && pe.name[0] && strtoul(pe.id, NULL, 16) == sn.env_id) {
            snprintf(b, n, "%s", pe.name);
        } else {
            snprintf(b, n, "%s %08lX", sn.area ? "AREA" : "PLACE", (unsigned long)sn.env_id);
        }
        return;
    }
    if (!have) {
        snprintf(b, n, "%s", es.pending ? "LEARNING THIS PLACE" : "UNKNOWN PLACE");
    } else if (pe.name[0]) {
        snprintf(b, n, "%s", pe.name);
    } else {
        snprintf(b, n, "PLACE %s", pe.id);
    }
}

static void set_text(lv_obj_t *l, const char *txt)
{
    const char *cur = lv_label_get_text(l);
    if (!cur || strcmp(cur, txt) != 0) {
        lv_label_set_text(l, txt);
    }
}

typedef struct {
    uint8_t mac[6];
    uint8_t src;
} target_t;

#define TARGETS 64
static target_t s_targets[TARGETS];
static uint8_t s_target_next;

static target_t *target_keep(const uint8_t mac[6], uint8_t src)
{
    target_t *t = &s_targets[s_target_next];
    s_target_next = (uint8_t)((s_target_next + 1) % TARGETS);
    memcpy(t->mac, mac, 6);
    t->src = src;
    return t;
}

#define HOME_CARD_W (TDS3_LCD_H_RES - 16 - 16 - 6)

#define HOME_FIT_W  (HOME_CARD_W - 6)

#define HOME_RADIO_W 44
#define HOME_TITLE_W (HOME_CARD_W - HOME_RADIO_W - 4)
#define CHIP_W      ((TDS3_LCD_H_RES - 16 - 6) / 2)
#define CHIP_TXT_X  28
#define CHIP_TXT_W  (CHIP_W - CHIP_TXT_X - 3)

static lv_obj_t *s_h_title;
static lv_obj_t *s_h_count;
static lv_obj_t *s_h_sub1;
static lv_obj_t *s_h_sub2;
static lv_obj_t *s_h_state;
static lv_obj_t *s_h_radio;
static lv_obj_t *s_h_card;
static lv_obj_t *s_h_pause;
static lv_obj_t *s_h_chip[SV_CAT_COUNT];
static lv_obj_t *s_h_chip_n[SV_CAT_COUNT];
static lv_obj_t *s_h_scr;
static lv_obj_t *s_h_status;
static lv_obj_t *s_h_results;
static lv_obj_t *s_h_life;
static lv_obj_t *s_h_rhead;
static lv_obj_t *s_h_date;
static lv_obj_t *s_h_motion;
static lv_obj_t *s_h_fix;

static uint8_t  s_h_last_tone = 0xFF;
static uint8_t  s_h_chip_state[SV_CAT_COUNT];
static bool     s_h_last_scan = true;
static int8_t   s_h_radio_scan = -1;

static bool set_fit(lv_obj_t *l, const char *txt, int32_t w)
{
    if (!l) {
        return false;
    }
    const char *cur = lv_label_get_text(l);
    if (cur && strcmp(cur, txt) == 0) {
        return false;
    }
    lv_label_set_text(l, txt);
    tds3_w_fit(l, w);
    return true;
}

static uint8_t tone_of(uint8_t conf)
{
    return conf ? (uint8_t)(1 + sv_conf_bucket(conf)) : 0;
}

static bool ui_busy(lv_obj_t *scroller)
{
    lv_indev_t *in = lv_indev_get_next(NULL);
    for (; in; in = lv_indev_get_next(in)) {
        if (lv_indev_get_type(in) == LV_INDEV_TYPE_POINTER &&
            lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED) {
            return true;
        }
    }
    return scroller && lv_obj_is_scrolling(scroller);
}

#define HOME_PAGE_W (TDS3_LCD_H_RES - 16 - 6)

static void status_extra_refresh(void)
{
    if (!s_h_date) {
        return;
    }
    char b[64];
    if (!sv_clock_now(b, sizeof(b), "%a %b %d  %H:%M %Z")) {
        snprintf(b, sizeof(b), "no time yet (needs GPS)");
    }
    set_fit(s_h_date, b, HOME_PAGE_W);

    sv_motion_info_t mi;
    sv_motion_get(&mi);
    if (mi.state == SV_MOTION_WALKING || mi.state == SV_MOTION_DRIVING) {
        snprintf(b, sizeof(b), "%s  %lu.%lu km, %lu min", sv_motion_name(mi.state),
                 (unsigned long)(mi.trip_m / 1000),
                 (unsigned long)(mi.trip_m % 1000 / 100),
                 (unsigned long)(mi.trip_s / 60));
    } else {
        snprintf(b, sizeof(b), "Motion: %s", sv_motion_name(mi.state));
    }
    set_fit(s_h_motion, b, HOME_PAGE_W);

    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);
    if (g.state != TDS3_GPS_FIX) {
        snprintf(b, sizeof(b), "%s", gps_word(g.state));
    } else if (mi.drift_ok) {
        snprintf(b, sizeof(b), "GPS: %u sats, drift ~%u m", (unsigned)g.sats,
                 (unsigned)mi.drift_m);
    } else {
        snprintf(b, sizeof(b), "GPS: %u sats", (unsigned)g.sats);
    }
    set_fit(s_h_fix, b, HOME_PAGE_W);
}

static void chip_paint(lv_obj_t *chip, lv_obj_t *num, uint8_t *last,
                       uint16_t active, uint16_t total, int32_t w)
{
    char b[16];
    snprintf(b, sizeof(b), "%u", (unsigned)active);
    if (total > active) {
        snprintf(b + strlen(b), sizeof(b) - strlen(b), "/%u", (unsigned)total);
    }
    set_fit(num, b, w);
    const uint8_t st = active ? 2 : total ? 1 : 0;
    if (st == *last) {
        return;
    }
    *last = st;
    lv_obj_set_style_border_color(chip, st == 2 ? tds3_col(TH->bad)
                                        : st == 1 ? tds3_col(TH->border)
                                                  : tds3_col(TH->border2), 0);
    lv_obj_set_style_text_color(num, st == 2 ? tds3_col(TH->bad)
                                     : st == 1 ? tds3_col(TH->text)
                                               : tds3_col(TH->dead), 0);
}

static void home_refresh(void)
{
    if (!s_h_count || ui_busy(s_h_status) || ui_busy(s_h_results) ||
        ui_busy(s_h_life)) {
        return;
    }

    sv_counts_t c;
    sv_detect_counts_in(&c, 0, SV_SCOPE_SESSION);

    char b[64];
    place_title(b, sizeof(b));
    set_fit(s_h_title, b, HOME_TITLE_W);

    snprintf(b, sizeof(b), "%u", (unsigned)c.active);
    if (strcmp(lv_label_get_text(s_h_count), b) != 0) {
        lv_label_set_text(s_h_count, b);
    }

    const uint8_t tone = tone_of(c.worst_conf);
    if (tone != s_h_last_tone) {
        s_h_last_tone = tone;
        lv_obj_set_style_text_color(s_h_count, conf_col(c.worst_conf), 0);
        lv_obj_set_style_border_color(s_h_card, conf_col(c.worst_conf), 0);
    }

    if (c.at_least < c.total) {
        snprintf(b, sizeof(b), "here now | %u-%u seen", (unsigned)c.at_least,
                 (unsigned)c.total);
    } else {
        snprintf(b, sizeof(b), "here now | %u seen", (unsigned)c.total);
    }
    set_fit(s_h_sub1, b, HOME_FIT_W);
    if (c.unread) {
        snprintf(b, sizeof(b), "%u conf  %u likely  %u new", (unsigned)c.confirmed,
                 (unsigned)c.likely, (unsigned)c.unread);
    } else {
        snprintf(b, sizeof(b), "%u confirmed  %u likely", (unsigned)c.confirmed,
                 (unsigned)c.likely);
    }
    set_fit(s_h_sub2, b, HOME_FIT_W);

    sv_radio_stats_t rs;
    sv_radio_stats(&rs);
    const bool scanning = sv_radio_scanning();
    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);
    const char *gps = gps_word(g.state);
    if (scanning) {
        snprintf(b, sizeof(b), "ch%u", (unsigned)rs.channel);
    } else {
        snprintf(b, sizeof(b), "%s", sv_radio_paused_for_ap() ? "WebAP" : "paused");
    }
    set_text(s_h_radio, b);
    if (scanning != s_h_radio_scan) {
        s_h_radio_scan = scanning;
        lv_obj_set_style_text_color(s_h_radio, tds3_col(scanning ? TH->accent : TH->bad), 0);
    }
    set_fit(s_h_state, gps, HOME_FIT_W);
    if (s_h_pause && scanning != s_h_last_scan) {
        s_h_last_scan = scanning;
        lv_obj_t *l = lv_obj_get_child(s_h_pause, 0);
        if (l) {
            lv_label_set_text(l, scanning ? "Pause" : "Start");
        }
    }

    if (c.at_least < c.total) {
        snprintf(b, sizeof(b), "This session: %u-%u seen, %u here",
                 (unsigned)c.at_least, (unsigned)c.total, (unsigned)c.active);
    } else {
        snprintf(b, sizeof(b), "This session: %u seen, %u here",
                 (unsigned)c.total, (unsigned)c.active);
    }
    set_fit(s_h_rhead, b, HOME_PAGE_W);

    status_extra_refresh();

    for (int k = 1; k < SV_CAT_COUNT; k++) {
        if (!s_h_chip[k]) {
            continue;
        }
        chip_paint(s_h_chip[k], s_h_chip_n[k], &s_h_chip_state[k],
                   c.active_by_cat[k], c.by_cat[k], CHIP_TXT_W);
    }
}

static void open_all(lv_event_t *e)
{
    (void)e;
    sv_ui_detections_open(SV_CAT_NONE);
}

#define CHIP_STORED 0x80

static void open_cat(lv_event_t *e)
{
    const uint8_t v = (uint8_t)(uintptr_t)lv_event_get_user_data(e);
    if (v & CHIP_STORED) {
        sv_ui_session_open(SV_SESS_LAST, v & ~CHIP_STORED);
    } else {
        sv_ui_detections_open(v);
    }
}

static void pause_clicked(lv_event_t *e)
{
    (void)e;

    if (!sv_radio_scanning() && sv_radio_paused_for_ap()) {
        lv_obj_t *body = tds3_popup_open("WebAP is on");
        tds3_popup_note(body, "Scanning can't start while the WebAP is on. "
                              "Turn the WebAP off, then press Start.");
        return;
    }
    sv_radio_set_scanning(!sv_radio_scanning());
    home_refresh();
}

static void home_gone(lv_event_t *e)
{

    if (lv_event_get_target(e) != s_h_scr) {
        return;
    }
    s_h_scr = NULL;
    s_h_title = s_h_count = s_h_sub1 = s_h_sub2 = s_h_state = s_h_card = s_h_pause = NULL;
    s_h_radio = NULL;
    s_h_status = s_h_results = s_h_life = NULL;
    s_h_rhead = s_h_date = s_h_motion = s_h_fix = NULL;
    memset(s_h_chip, 0, sizeof(s_h_chip));
    memset(s_h_chip_n, 0, sizeof(s_h_chip_n));
}

static const uint8_t k_home_order[] = {
    SV_CAT_ALPR,    SV_CAT_CCTV,    SV_CAT_AUDIO,   SV_CAT_BODYCAM,
    SV_CAT_FLEET,   SV_CAT_DRONE,   SV_CAT_HIDDEN,  SV_CAT_TRACKER,
    SV_CAT_HOMECAM, SV_CAT_GLASSES, SV_CAT_WEAPON,  SV_CAT_DASHCAM,
    SV_CAT_LAW,     SV_CAT_BEACON,  SV_CAT_GENERIC,
};

static lv_obj_t *chip(lv_obj_t *parent, uint8_t cat, bool stored)
{
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_size(b, CHIP_W, 40);
    lv_obj_set_style_bg_color(b, tds3_col(TH->panel), 0);
    lv_obj_set_style_bg_color(b, tds3_col(TH->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(b, 8, 0);
    lv_obj_set_style_border_width(b, 2, 0);
    lv_obj_set_style_border_color(b, tds3_col(TH->border2), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_set_style_pad_all(b, 0, 0);
    lv_obj_remove_flag(b, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_add_flag(b, LV_OBJ_FLAG_SCROLL_CHAIN);
    lv_obj_add_event_cb(b, open_cat, LV_EVENT_CLICKED,
                        (void *)(uintptr_t)(cat | (stored ? CHIP_STORED : 0)));

    lv_obj_t *ic = tds3_w_icon(b, cat_icon(cat), tds3_col(TH->accent2));
    if (ic) {
        lv_obj_align(ic, LV_ALIGN_LEFT_MID, 2, 0);
    }
    lv_obj_t *n = lv_label_create(b);
    lv_label_set_text(n, "0");
    lv_obj_set_style_text_color(n, tds3_col(TH->dead), 0);
    tds3_w_fit(n, CHIP_TXT_W);
    lv_obj_align(n, LV_ALIGN_TOP_LEFT, CHIP_TXT_X, 3);

    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, sv_cat_short(cat));
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    tds3_w_fit(l, CHIP_TXT_W);

    if (lv_obj_get_style_text_font(l, 0) == &lv_font_montserrat_14) {
        lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    }
    lv_obj_align(l, LV_ALIGN_BOTTOM_LEFT, CHIP_TXT_X, -3);

    if (!stored) {
        s_h_chip[cat] = b;
        s_h_chip_n[cat] = n;
        s_h_chip_state[cat] = 0;
    }
    return b;
}

static lv_obj_t *home_line(lv_obj_t *parent, lv_color_t col)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_style_text_color(l, col, 0);
    lv_obj_set_width(l, HOME_CARD_W);
    return l;
}

static lv_obj_t *chip_grid(lv_obj_t *parent, bool stored)
{

    lv_obj_t *grid = lv_obj_create(parent);
    lv_obj_set_width(grid, lv_pct(100));
    lv_obj_set_height(grid, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(grid, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(grid, 0, 0);
    lv_obj_set_style_pad_all(grid, 0, 0);
    lv_obj_set_style_pad_row(grid, 6, 0);
    lv_obj_set_style_pad_column(grid, 6, 0);
    lv_obj_remove_flag(grid, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(grid, LV_FLEX_FLOW_ROW_WRAP);
    for (size_t i = 0; i < sizeof(k_home_order); i++) {
        chip(grid, k_home_order[i], stored);
    }
    return grid;
}

static lv_obj_t *page_note(lv_obj_t *parent, lv_color_t col)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_style_text_color(l, col, 0);
    lv_obj_set_width(l, HOME_PAGE_W);
    return l;
}

void sv_ui_home(lv_obj_t *status)
{
    lv_obj_t *scr = lv_obj_get_screen(status);
    s_h_scr = scr;
    s_h_status = status;
    s_h_last_tone = 0xFF;
    s_h_last_scan = true;
    s_h_radio_scan = -1;
    lv_obj_add_event_cb(scr, home_gone, LV_EVENT_DELETE, NULL);

    s_h_card = lv_button_create(status);
    lv_obj_set_width(s_h_card, lv_pct(100));
    lv_obj_set_height(s_h_card, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_color(s_h_card, tds3_col(TH->panel), 0);
    lv_obj_set_style_bg_color(s_h_card, tds3_col(TH->panel_alt), LV_STATE_PRESSED);
    lv_obj_set_style_radius(s_h_card, 10, 0);
    lv_obj_set_style_border_width(s_h_card, 3, 0);
    lv_obj_set_style_border_color(s_h_card, tds3_col(TH->good), 0);
    lv_obj_set_style_shadow_width(s_h_card, 0, 0);
    lv_obj_set_style_pad_all(s_h_card, 8, 0);
    lv_obj_set_style_pad_row(s_h_card, 1, 0);
    lv_obj_set_flex_flow(s_h_card, LV_FLEX_FLOW_COLUMN);
    lv_obj_add_flag(s_h_card, LV_OBJ_FLAG_SCROLL_CHAIN);
    lv_obj_add_event_cb(s_h_card, open_all, LV_EVENT_CLICKED, NULL);

    s_h_title = lv_label_create(s_h_card);
    lv_label_set_text(s_h_title, "");
    lv_obj_set_style_text_color(s_h_title, tds3_col(TH->accent), 0);
    lv_obj_set_style_text_font(s_h_title, &lv_font_montserrat_12, 0);
    lv_obj_set_width(s_h_title, HOME_TITLE_W);
    one_line(s_h_title);

    s_h_radio = lv_label_create(s_h_card);
    lv_label_set_text(s_h_radio, "");
    lv_obj_add_flag(s_h_radio, LV_OBJ_FLAG_FLOATING);
    lv_obj_set_style_text_font(s_h_radio, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_align(s_h_radio, LV_TEXT_ALIGN_RIGHT, 0);
    lv_obj_set_width(s_h_radio, HOME_RADIO_W);
    lv_obj_align(s_h_radio, LV_ALIGN_TOP_RIGHT, 0, 0);

    s_h_count = lv_label_create(s_h_card);
    lv_label_set_text(s_h_count, "0");
    lv_obj_set_style_text_font(s_h_count, &lv_font_montserrat_40, 0);

    s_h_sub1 = home_line(s_h_card, tds3_col(TH->text));
    s_h_sub2 = home_line(s_h_card, tds3_col(TH->text));
    s_h_state = home_line(s_h_card, tds3_col(TH->muted));

    s_h_pause = tds3_w_button(status, "Pause", tds3_col(TH->accent), pause_clicked,
                              NULL);
    lv_obj_set_height(s_h_pause, 40);

    s_h_date = page_note(status, tds3_col(TH->text));
    s_h_motion = page_note(status, tds3_col(TH->muted));
    s_h_fix = page_note(status, tds3_col(TH->muted));

    home_refresh();
}

void sv_ui_home_results(lv_obj_t *page)
{
    s_h_results = page;
    s_h_rhead = page_note(page, tds3_col(TH->muted));
    chip_grid(page, false);
    memset(s_h_chip_state, 0, sizeof(s_h_chip_state));
    home_refresh();
}

static lv_obj_t *s_last_page;

static void sess_when(char *b, size_t n, const sv_sess_info_t *si)
{
    char a[32], z[32];
    const unsigned mins = (unsigned)(si->up_s / 60);
    if (sv_clock_fmt(a, sizeof(a), si->start_utc, true) &&
        sv_clock_fmt(z, sizeof(z), si->end_utc, true)) {
        snprintf(b, n, "%s to %s", a, z);
    } else {
        snprintf(b, n, "ran %u h %02u min, no clock", mins / 60, mins % 60);
    }
}

static void last_keep_clicked(lv_event_t *e);
static void last_clear_clicked(lv_event_t *e);
static void last_open_all(lv_event_t *e)
{
    (void)e;
    sv_ui_session_open(SV_SESS_LAST, SV_CAT_NONE);
}
static void kept_open_all(lv_event_t *e)
{
    (void)e;
    sv_ui_session_open(SV_SESS_KEPT, SV_CAT_NONE);
}

void sv_ui_home_last(lv_obj_t *page)
{
    s_last_page = page;
    sv_sess_info_t si, ki;
    const bool have = sv_sess_info(SV_SESS_LAST, &si);
    const bool kept = sv_sess_info(SV_SESS_KEPT, &ki) && !(have && si.kept);
    char b[160];

    lv_obj_t *head = page_note(page, tds3_col(TH->text));
    lv_label_set_long_mode(head, LV_LABEL_LONG_WRAP);
    if (!have) {
        lv_label_set_text(head, "No earlier session stored yet. This session is "
                                "saved as it runs, and is here after the next "
                                "restart.");
    } else if (!si.readable) {
        lv_label_set_text(head, "The last session was saved by an older firmware "
                                "and can't be read by this one.");
    } else {
        const unsigned mins = (unsigned)(si.up_s / 60);
        char w[72];
        sess_when(w, sizeof(w), &si);
        snprintf(b, sizeof(b), "%u detections, %u h %02u min%s\n%s", (unsigned)si.rows,
                 mins / 60, mins % 60, si.kept ? "  (kept)" : "", w);
        lv_label_set_text(head, b);

        lv_obj_t *rv = tds3_w_button(page, "Review last session", tds3_col(TH->accent),
                                     last_open_all, NULL);
        lv_obj_set_height(rv, 40);
        if (!si.kept) {
            lv_obj_t *kp = tds3_w_button(page, "Keep it", tds3_col(TH->good),
                                         last_keep_clicked, NULL);
            lv_obj_set_height(kp, 40);
        }

        int nc[SV_CAT_COUNT] = { 0 };
        const int n = sv_sess_rows(SV_SESS_LAST, s_rows, SV_HITS_MAX);
        for (int i = 0; i < n; i++) {
            nc[s_rows[i].cat < SV_CAT_COUNT ? s_rows[i].cat : 0]++;
        }
        lv_obj_t *grid = chip_grid(page, true);
        for (uint32_t i = 0; i < lv_obj_get_child_count(grid); i++) {
            lv_obj_t *ch = lv_obj_get_child(grid, (int32_t)i);
            const uint8_t k = k_home_order[i];
            lv_obj_t *num = lv_obj_get_child(ch, 1);
            uint8_t st = 0;
            if (num) {
                chip_paint(ch, num, &st, 0, (uint16_t)nc[k], CHIP_TXT_W);
            }
        }
    }

    if (kept) {
        lv_obj_t *kh = page_note(page, tds3_col(TH->muted));
        lv_label_set_long_mode(kh, LV_LABEL_LONG_WRAP);
        char w[72];
        sess_when(w, sizeof(w), &ki);
        snprintf(b, sizeof(b), "Kept: %u detections, %s", (unsigned)ki.rows, w);
        lv_label_set_text(kh, b);
        lv_obj_t *ko = tds3_w_button(page, "Review kept session", tds3_col(TH->accent),
                                     kept_open_all, NULL);
        lv_obj_set_height(ko, 40);
    }
    if (have || kept) {
        lv_obj_t *cl = tds3_w_button(page, kept && !have ? "Delete kept session"
                                                         : "Delete last session",
                                     tds3_col(TH->bad), last_clear_clicked, NULL);
        lv_obj_set_height(cl, 40);
    }
}

static void last_rebuild(void)
{
    if (s_last_page) {
        lv_obj_clean(s_last_page);
        sv_ui_home_last(s_last_page);
    }
}

static void last_keep_clicked(lv_event_t *e)
{
    (void)e;
    sv_sess_keep();
    lv_async_call((lv_async_cb_t)last_rebuild, NULL);
}

static void last_clear_confirmed(lv_event_t *e)
{
    (void)e;
    tds3_popup_close();
    sv_sess_info_t si;
    sv_sess_clear(sv_sess_info(SV_SESS_LAST, &si) ? SV_SESS_LAST : SV_SESS_KEPT);
    lv_async_call((lv_async_cb_t)last_rebuild, NULL);
}

static void last_clear_clicked(lv_event_t *e)
{
    (void)e;
    lv_obj_t *body = tds3_popup_open("Delete it?");
    tds3_popup_note(body, "The stored session goes for good. This session is not "
                          "touched.");
    tds3_w_button(body, "Delete", tds3_col(TH->bad), last_clear_confirmed, NULL);
}

void sv_ui_home_release(void)
{
    s_h_results = s_h_life = NULL;
    s_h_rhead = NULL;
    s_last_page = NULL;
    memset(s_h_chip, 0, sizeof(s_h_chip));
    memset(s_h_chip_n, 0, sizeof(s_h_chip_n));
}

static lv_obj_t *s_list;
static lv_obj_t *s_list_head;
static uint8_t s_list_cat;
static uint8_t s_list_sort;
static uint8_t s_list_scope = SV_SCOPE_SESSION;

static uint8_t s_list_src;
static lv_timer_t *s_list_timer;

static void detail_stored_open(uint8_t which, const uint8_t mac[6], uint8_t src);

static void detail_clicked(lv_event_t *e)
{
    const target_t *t = lv_event_get_user_data(e);
    if (s_list_src) {
        detail_stored_open((uint8_t)(s_list_src - 1), t->mac, t->src);
    } else {
        sv_ui_detail_open(t->mac, t->src);
    }
}

static void ago_from(char *buf, size_t n, uint32_t last_s, uint32_t end_s)
{
    const uint32_t d = end_s >= last_s ? end_s - last_s : 0;
    if (d < 60) {
        snprintf(buf, n, "at the end");
    } else if (d < 3600) {
        snprintf(buf, n, "%lum before end", (unsigned long)(d / 60));
    } else {
        snprintf(buf, n, "%luh before end", (unsigned long)(d / 3600));
    }
}

static sv_sort_t s_st_sort;

static int st_cmp(const void *pa, const void *pb)
{
    const sv_hit_t *a = pa, *b = pb;
    switch (s_st_sort) {
    case SV_SORT_CONF:   return (int)b->conf - (int)a->conf;
    case SV_SORT_SIGNAL: return (int)b->rssi_best - (int)a->rssi_best;
    default:             return b->last_s > a->last_s ? 1 : b->last_s < a->last_s ? -1 : 0;
    }
}

static int stored_rows(sv_sess_which_t w, uint8_t cat, sv_sort_t sort)
{
    const int n = sv_sess_rows(w, s_rows, SV_HITS_MAX);
    int k = 0;
    for (int i = 0; i < n; i++) {
        if (cat == SV_CAT_NONE || s_rows[i].cat == cat) {
            s_rows[k++] = s_rows[i];
        }
    }
    s_st_sort = sort;
    qsort(s_rows, (size_t)k, sizeof(s_rows[0]), st_cmp);
    return k;
}

static void coord_str(char *b, size_t n, int32_t e7)
{
    const uint32_t a = (uint32_t)(e7 < 0 ? -(int64_t)e7 : e7);
    snprintf(b, n, "%s%lu.%05lu", e7 < 0 ? "-" : "", (unsigned long)(a / 10000000),
             (unsigned long)(a % 10000000 / 100));
}

static void row_small(lv_obj_t *parent, const char *txt, int32_t w)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, txt);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_10, 0);
    lv_obj_set_width(l, w);
    one_line(l);
}

static void list_row(lv_obj_t *parent, const sv_hit_t *h)
{
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_width(b, lv_pct(100));
    lv_obj_set_height(b, LV_SIZE_CONTENT);
    lv_obj_set_style_min_height(b, 46, 0);
    lv_obj_set_style_bg_color(b, tds3_col(TH->panel), 0);
    lv_obj_set_style_bg_color(b, tds3_col(TH->accent), LV_STATE_PRESSED);
    lv_obj_set_style_radius(b, 6, 0);
    lv_obj_set_style_border_width(b, 5, 0);
    lv_obj_set_style_border_side(b, LV_BORDER_SIDE_LEFT, 0);
    lv_obj_set_style_border_color(b, conf_col(h->conf), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_set_style_pad_all(b, 5, 0);
    lv_obj_set_style_pad_left(b, 8 + TDS3_ICON_SIZE, 0);
    lv_obj_set_style_pad_row(b, 1, 0);
    lv_obj_set_flex_flow(b, LV_FLEX_FLOW_COLUMN);
    lv_obj_add_event_cb(b, detail_clicked, LV_EVENT_CLICKED,
                        target_keep(h->mac, h->src));

    lv_obj_t *ic = tds3_w_icon(b, cat_icon(h->cat), conf_col(h->conf));
    if (ic) {
        lv_obj_add_flag(ic, LV_OBJ_FLAG_IGNORE_LAYOUT);
        lv_obj_align(ic, LV_ALIGN_LEFT_MID, -(TDS3_ICON_SIZE + 3), 0);
    }

    const int32_t w = TDS3_LCD_H_RES - 16 - 18 - TDS3_ICON_SIZE;
    lv_obj_t *t = lv_label_create(b);
    lv_label_set_text(t, h->label);
    lv_obj_set_style_text_color(t, tds3_col(TH->text), 0);
    lv_obj_set_style_text_font(t, &lv_font_montserrat_12, 0);
    lv_obj_set_width(t, w);
    one_line(t);

    char when[24], sub[64];
    if (s_list_src) {

        if (!clock_str(when, sizeof(when), h->last_utc, true)) {
            sv_sess_info_t si;
            sv_sess_info((sv_sess_which_t)(s_list_src - 1), &si);
            ago_from(when, sizeof(when), h->last_s, si.up_s);
        }
    } else if (h->prior) {
        if (!clock_str(when, sizeof(when), h->last_utc, true)) {
            snprintf(when, sizeof(when), "earlier session");
        }
    } else {
        ago(when, sizeof(when), h->last_s);
    }
    snprintf(sub, sizeof(sub), "%u%% %s  %d dBm  %s", (unsigned)h->conf,
             sv_cat_short(h->cat), (int)h->rssi_last, when);
    lv_obj_t *s = lv_label_create(b);
    lv_label_set_text(s, sub);
    lv_obj_set_style_text_color(s, tds3_col(TH->muted), 0);
    lv_obj_set_style_text_font(s, &lv_font_montserrat_10, 0);
    lv_obj_set_width(s, w);
    one_line(s);

    if (h->name[0]) {
        lv_obj_t *n = lv_label_create(b);
        lv_label_set_text(n, h->name);
        lv_obj_set_style_text_color(n, tds3_col(TH->muted), 0);
        lv_obj_set_style_text_font(n, &lv_font_montserrat_10, 0);
        lv_obj_set_width(n, w);
        one_line(n);
    }

    char pos[32], at[32];
    if (h->has_pos) {
        char la[14], lo[14];
        coord_str(la, sizeof(la), h->lat_e7);
        coord_str(lo, sizeof(lo), h->lon_e7);
        snprintf(pos, sizeof(pos), "%s, %s", la, lo);
    } else {
        snprintf(pos, sizeof(pos), "no GPS fix");
    }
    row_small(b, pos, w);
    if (clock_str(at, sizeof(at), h->last_utc, h->prior || s_list_src)) {
        row_small(b, at, w);
    }
}

#define LIST_ROWS_SHOWN 48

static void list_fill(void)
{
    if (!s_list) {
        return;
    }
    const int32_t y = lv_obj_get_scroll_y(lv_obj_get_parent(s_list));
    lv_obj_clean(s_list);

    int n;
    if (s_list_src) {
        n = stored_rows((sv_sess_which_t)(s_list_src - 1), s_list_cat,
                        (sv_sort_t)s_list_sort);
    } else {
        n = sv_detect_copy(s_rows, SV_HITS_MAX, s_list_cat, 0,
                           (sv_scope_t)s_list_scope, (sv_sort_t)s_list_sort);
    }
    char b[64];
    static const char *const SORT[] = { "recent", "confidence", "signal" };
    snprintf(b, sizeof(b), "%d %s  |  by %s", n,
             s_list_src == SV_SESS_LAST + 1 ? "last session"
             : s_list_src                   ? "kept session"
             : s_list_scope == SV_SCOPE_NOW ? "here now"
                                            : "this session",
             SORT[s_list_sort % 3]);
    lv_label_set_text(s_list_head, b);

    if (!n) {
        lv_obj_t *l = lv_label_create(s_list);
        lv_obj_set_width(l, lv_pct(100));
        lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
        lv_label_set_text(l, s_list_src ? "Nothing of this kind in that session."
            : sv_radio_scanning()
            ? "Nothing matched yet. Keep scanning - some devices only "
              "transmit every few minutes."
            : "Scanning is paused. Nothing new will appear until it is on.");
    }
    for (int i = 0; i < n && i < LIST_ROWS_SHOWN; i++) {
        list_row(s_list, &s_rows[i]);
    }
    if (n > LIST_ROWS_SHOWN) {
        lv_obj_t *l = lv_label_create(s_list);
        snprintf(b, sizeof(b), "+%d more - the WebAP shows all", n - LIST_ROWS_SHOWN);
        lv_label_set_text(l, b);
        lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    }
    lv_obj_update_layout(lv_obj_get_parent(s_list));
    lv_obj_scroll_to_y(lv_obj_get_parent(s_list), y, LV_ANIM_OFF);
}

static void list_tick(lv_timer_t *t)
{
    (void)t;

    lv_indev_t *in = lv_indev_active();
    if (in && lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED) {
        return;
    }
    list_fill();
}

static void list_gone(lv_event_t *e)
{
    (void)e;
    s_list = NULL;
    s_list_head = NULL;
    if (s_list_timer) {
        lv_timer_delete(s_list_timer);
        s_list_timer = NULL;
    }
}

static void sort_clicked(lv_event_t *e)
{
    (void)e;
    s_list_sort = (uint8_t)((s_list_sort + 1) % 3);
    list_fill();
}

static void scope_clicked(lv_event_t *e)
{
    (void)e;

    s_list_scope = s_list_scope == SV_SCOPE_NOW ? SV_SCOPE_SESSION : SV_SCOPE_NOW;
    list_fill();
}

static lv_obj_t *small_btn(lv_obj_t *parent, const char *txt, lv_event_cb_t cb)
{
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_size(b, (TDS3_LCD_H_RES - 16 - 6) / 2, 32);
    lv_obj_set_style_bg_color(b, tds3_col(TH->accent), 0);
    lv_obj_set_style_radius(b, 7, 0);
    lv_obj_set_style_border_width(b, 2, 0);
    lv_obj_set_style_border_color(b, tds3_col(TH->border), 0);
    lv_obj_set_style_shadow_width(b, 0, 0);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    lv_obj_t *l = lv_label_create(b);
    lv_label_set_text(l, txt);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(l, tds3_col(TH->on_accent), 0);
    lv_obj_center(l);
    return b;
}

static void list_open(uint8_t cat, uint8_t src)
{
    s_list_cat = cat;
    s_list_src = src;
    char title[40];
    snprintf(title, sizeof(title), "%s%s",
             src == SV_SESS_LAST + 1 ? "Last: " : src ? "Kept: " : "",
             cat == SV_CAT_NONE ? "Detections" : sv_cat_name(cat));
    if (s_list_scope == SV_SCOPE_LIFETIME) {
        s_list_scope = SV_SCOPE_SESSION;
    }
    lv_obj_t *c = tds3_nav_open(title);
    lv_obj_add_event_cb(lv_obj_get_parent(c), list_gone, LV_EVENT_DELETE, NULL);
    lv_obj_set_style_pad_row(c, 5, 0);

    if (cat != SV_CAT_NONE) {
        lv_obj_t *bl = lv_label_create(c);
        lv_obj_set_width(bl, lv_pct(100));
        lv_label_set_long_mode(bl, LV_LABEL_LONG_WRAP);
        lv_obj_set_style_text_font(bl, &lv_font_montserrat_10, 0);
        lv_obj_set_style_text_color(bl, tds3_col(TH->muted), 0);
        lv_label_set_text(bl, sv_cat_blurb(cat));
    }

    lv_obj_t *row = lv_obj_create(c);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_set_style_pad_column(row, 6, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
    small_btn(row, "Sort", sort_clicked);
    if (!src) {
        small_btn(row, "Now / session", scope_clicked);
    }

    s_list_head = lv_label_create(c);
    lv_obj_set_width(s_list_head, lv_pct(100));
    lv_obj_set_style_text_font(s_list_head, &lv_font_montserrat_10, 0);
    one_line(s_list_head);
    lv_obj_set_style_text_color(s_list_head, tds3_col(TH->muted), 0);

    s_list = lv_obj_create(c);
    lv_obj_set_width(s_list, lv_pct(100));
    lv_obj_set_height(s_list, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(s_list, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_list, 0, 0);
    lv_obj_set_style_pad_all(s_list, 0, 0);
    lv_obj_set_style_pad_row(s_list, 5, 0);
    lv_obj_remove_flag(s_list, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(s_list, LV_FLEX_FLOW_COLUMN);

    list_fill();
    if (!src) {
        sv_detect_mark_read();
        if (!s_list_timer) {
            s_list_timer = lv_timer_create(list_tick, 2500, NULL);
        }
    } else if (s_list_timer) {
        lv_timer_delete(s_list_timer);
        s_list_timer = NULL;
    }
}

void sv_ui_detections_open(uint8_t cat)
{
    list_open(cat, 0);
}

void sv_ui_session_open(uint8_t which, uint8_t cat)
{
    list_open(cat, (uint8_t)(which + 1));
}

static lv_obj_t   *s_d_next;
static lv_timer_t *s_d_timer;
static uint8_t     s_d_mac[6], s_d_src;

static void mmss(char *b, size_t n, uint32_t s)
{
    if (s >= 3600) {
        snprintf(b, n, "%lu:%02lu:%02lu", (unsigned long)(s / 3600),
                 (unsigned long)(s / 60 % 60), (unsigned long)(s % 60));
    } else {
        snprintf(b, n, "%lu:%02lu", (unsigned long)(s / 60), (unsigned long)(s % 60));
    }
}

static void next_change_text(char *b, size_t n, const sv_hit_t *h)
{
    uint32_t in = 0, tol = 0;
    if (!sv_detect_next_change(h, &in, &tol)) {
        snprintf(b, n, "-");
    } else if (in <= tol || h->clk.period_ms / 1000 - in <= tol) {
        snprintf(b, n, "due now");
    } else {
        mmss(b, n, in);
    }
}

static void detail_tick(lv_timer_t *t)
{
    (void)t;
    sv_hit_t h;
    if (!s_d_next || !sv_detect_get(s_d_mac, s_d_src, &h)) {
        return;
    }
    char b[16];
    next_change_text(b, sizeof(b), &h);
    if (strcmp(lv_label_get_text(s_d_next), b) != 0) {
        lv_label_set_text(s_d_next, b);
        tds3_w_fit(s_d_next, lv_obj_get_width(s_d_next));
    }
}

static void detail_gone(lv_event_t *e)
{

    if (lv_event_get_user_data(e) != s_d_next) {
        return;
    }
    s_d_next = NULL;
    if (s_d_timer) {
        lv_timer_delete(s_d_timer);
        s_d_timer = NULL;
    }
}

static const char *link_short(uint8_t how)
{
    switch (how) {
    case SV_LINK_GAP:    return "gap";
    case SV_LINK_CLOCK:  return "clock";
    case SV_LINK_RETURN: return "return";
    case SV_LINK_REJOIN: return "rejoin";
    default:             return "";
    }
}

static void detail_clock(lv_obj_t *card, const sv_hit_t *h)
{
    char b[16];
    const sv_clk_state_t st = sv_detect_clock_state(h);
    if (st == SV_CLK_NONE) {
        return;
    }
    if (st == SV_CLK_LEARNING) {
        tds3_w_row(card, "changes every", "learning", tds3_col(TH->muted));
    } else {
        mmss(b, sizeof(b), (h->clk.period_ms + 500) / 1000);
        if (st == SV_CLK_MEASURED) {
            strncat(b, "?", sizeof(b) - strlen(b) - 1);
        }
        tds3_w_row(card, "changes every", b,
                   tds3_col(st == SV_CLK_LOCKED ? TH->text : TH->muted));
    }
    if (st == SV_CLK_LOCKED) {
        snprintf(b, sizeof(b), "%u s", (unsigned)(h->clk.jit_s ? h->clk.jit_s : 1));
        tds3_w_row(card, "give or take", b, tds3_col(TH->text));
        snprintf(b, sizeof(b), "%u times", (unsigned)h->clk.on_time);
        tds3_w_row(card, "on its clock", b, tds3_col(TH->text));
    }
    if (st != SV_CLK_LEARNING && !h->prior) {
        next_change_text(b, sizeof(b), h);
        tds3_w_row(card, "next change in", b, tds3_col(TH->text));
        lv_obj_t *row = lv_obj_get_child(card, -1);
        s_d_next = row ? lv_obj_get_child(row, 1) : NULL;
        if (s_d_next) {
            memcpy(s_d_mac, h->mac, 6);
            s_d_src = h->src;
            if (!s_d_timer) {
                s_d_timer = lv_timer_create(detail_tick, 1000, NULL);
            }
            lv_obj_add_event_cb(card, detail_gone, LV_EVENT_DELETE, s_d_next);
        }
    }
    if (h->last_link) {
        tds3_w_row(card, "last linked by", link_short(h->last_link), tds3_col(TH->text));
    }
}

static void locate_clicked(lv_event_t *e)
{
    const target_t *t = lv_event_get_user_data(e);
    sv_ui_locate_open(t->mac, t->src);
}

static void detail_build(sv_hit_t h, bool stored)
{
    if (stored) {
        h.prior = true;
        h.earlier = true;
        h.settling = false;
    }
    lv_obj_t *c = tds3_nav_open(sv_cat_name(h.cat));

    lv_obj_t *card = tds3_w_card(c, h.label, cat_icon(h.cat));
    lv_obj_set_style_border_color(card, conf_col(h.conf), 0);

    char b[64];
    snprintf(b, sizeof(b), "%u%% %s", (unsigned)h.conf, sv_conf_name(h.conf));
    tds3_w_row(card, "confidence", b, conf_col(h.conf));

    lv_obj_t *why = lv_label_create(card);
    lv_obj_set_width(why, lv_pct(100));
    lv_label_set_long_mode(why, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_font(why, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(why, tds3_col(TH->text), 0);
    snprintf(b, sizeof(b), "Evidence: %s", h.why);
    lv_label_set_text(why, b);

    tds3_w_row(card, "heard as", sv_src_name(h.src), tds3_col(TH->text));
    if (h.name[0]) {
        tds3_w_row(card, h.src == SV_SRC_BLE ? "name" : "SSID", h.name,
                   tds3_col(TH->text));
    }
    if (h.vendor[0]) {
        tds3_w_row(card, "vendor", h.vendor, tds3_col(TH->text));
    }
    if (h.appearance) {

        const char *ap = tds3_eui_appearance(h.appearance);
        if (!ap) {
            snprintf(b, sizeof(b), "0x%04X", (unsigned)h.appearance);
            ap = b;
        }
        tds3_w_row(card, "appearance", ap, tds3_col(TH->text));
    }
    mac_str(b, sizeof(b), h.mac);
    tds3_w_row(card, "address", b, tds3_col(TH->text));
    if (h.random_addr) {
        tds3_w_row(card, "", h.settling ? "new address, checking for a rotation"
                                        : "randomised address",
                   tds3_col(TH->muted));
    }
    if (h.rotations) {
        snprintf(b, sizeof(b), "%u times", (unsigned)h.rotations);
        tds3_w_row(card, "address changed", b, tds3_col(TH->text));
    }
    detail_clock(card, &h);
    if (h.channel) {
        snprintf(b, sizeof(b), "%u", (unsigned)h.channel);
        tds3_w_row(card, "channel", b, tds3_col(TH->text));
    }
    snprintf(b, sizeof(b), "%d / best %d", (int)h.rssi_last, (int)h.rssi_best);
    tds3_w_row(card, "signal dBm", b, tds3_col(TH->text));
    snprintf(b, sizeof(b), "%u times", (unsigned)h.count);
    tds3_w_row(card, "heard", b, tds3_col(TH->text));
    if (h.has_pos) {
        snprintf(b, sizeof(b), "%.5f", h.lat_e7 / 1e7);
        tds3_w_row(card, "lat (strongest)", b, tds3_col(TH->text));
        snprintf(b, sizeof(b), "%.5f", h.lon_e7 / 1e7);
        tds3_w_row(card, "lon", b, tds3_col(TH->text));
    } else {
        tds3_w_row(card, "position", "no GPS fix yet", tds3_col(TH->muted));
    }

    char clk[24];
    const bool have_first = clock_str(clk, sizeof(clk), h.first_utc, h.earlier);
    if (h.earlier) {
        tds3_w_row(card, "first", have_first ? clk : "earlier session",
                   tds3_col(have_first ? TH->text : TH->muted));
    } else {
        ago(b, sizeof(b), h.first_s);
        if (have_first) {
            snprintf(b + strlen(b), sizeof(b) - strlen(b), ", %s", clk);
        }
        tds3_w_row(card, "first", b, tds3_col(TH->text));
    }

    if (h.ctx_first == SV_CTX_PLACE && h.env_id[0]) {
        snprintf(b, sizeof(b), "place %s", h.env_id);
    } else if (h.ctx_first == SV_CTX_PLACE) {
        snprintf(b, sizeof(b), "unrecognised place");
    } else {
        snprintf(b, sizeof(b), "%s", sv_ctx_name(h.ctx_first));
    }
    tds3_w_row(card, "first seen", b, tds3_col(TH->text));
    b[0] = 0;
    for (int k = SV_CTX_PLACE; k <= SV_CTX_DRIVE; k++) {
        if (h.ctx_mask & (1u << k)) {
            snprintf(b + strlen(b), sizeof(b) - strlen(b), "%s%s", b[0] ? ", " : "",
                     sv_ctx_name((uint8_t)k));
        }
    }
    if (b[0]) {
        tds3_w_row(card, "heard while", b, tds3_col(TH->text));
    }
    const bool have_last = clock_str(clk, sizeof(clk), h.last_utc, h.prior);
    if (h.prior) {
        tds3_w_row(card, "last", have_last ? clk : "earlier session",
                   tds3_col(have_last ? TH->text : TH->muted));
    } else {
        ago(b, sizeof(b), h.last_s);
        if (have_last) {
            snprintf(b + strlen(b), sizeof(b) - strlen(b), ", %s", clk);
        }
        tds3_w_row(card, "last", b, tds3_col(TH->text));
    }

    if (!stored) {
        tds3_w_button(c, "Locate", tds3_col(TH->accent), locate_clicked,
                      target_keep(h.mac, h.src));
    }

    lv_obj_t *about = tds3_w_card_text(c, sv_cat_name(h.cat), TDS3_IC_READER);
    lv_label_set_text(about, sv_cat_blurb(h.cat));
}

void sv_ui_detail_open(const uint8_t mac[6], uint8_t src)
{
    sv_hit_t h;
    if (sv_detect_get(mac, src, &h)) {
        detail_build(h, false);
    }
}

static void detail_stored_open(uint8_t which, const uint8_t mac[6], uint8_t src)
{
    const int n = sv_sess_rows((sv_sess_which_t)which, s_rows, SV_HITS_MAX);
    for (int i = 0; i < n; i++) {
        if (s_rows[i].src == src && memcmp(s_rows[i].mac, mac, 6) == 0) {
            detail_build(s_rows[i], true);
            return;
        }
    }
}

static lv_obj_t *s_l_rssi, *s_l_trend, *s_l_near, *s_l_info, *s_l_bar;
static lv_obj_t *s_l_chart;
static lv_chart_series_t *s_l_ser;
static lv_timer_t *s_l_timer;

static void locate_tick(lv_timer_t *t)
{
    (void)t;
    if (!s_l_rssi) {
        return;
    }
    static sv_locate_t L;
    sv_detect_locate(&L);

    char b[96];
    if (!L.n) {
        lv_label_set_text(s_l_rssi, "--");
        lv_label_set_text(s_l_trend, "LISTENING");
        lv_obj_set_style_text_color(s_l_trend, tds3_col(TH->muted), 0);
        lv_label_set_text(s_l_near, "waiting for the first reading");
        lv_label_set_text(s_l_info, "Some devices transmit only every few "
                                    "seconds. Hold still until the first "
                                    "reading arrives.");
        return;
    }

    const int fast = L.fast_x10 / 10;
    snprintf(b, sizeof(b), "%d", fast);
    lv_label_set_text(s_l_rssi, b);

    const int diff = L.fast_x10 - L.slow_x10;
    const bool stale = L.last_age_ms > 8000;
    const char *word;
    lv_color_t col;
    if (stale) {
        word = "LOST IT";
        col = tds3_col(TH->dead);
    } else if (diff > 25) {
        word = LV_SYMBOL_UP " WARMER";
        col = tds3_col(TH->bad);
    } else if (diff < -25) {
        word = LV_SYMBOL_DOWN " COLDER";
        col = tds3_col(TH->ble);
    } else {
        word = "STEADY";
        col = tds3_col(TH->warn);
    }
    lv_label_set_text(s_l_trend, word);
    lv_obj_set_style_text_color(s_l_trend, col, 0);
    lv_obj_set_style_text_color(s_l_rssi, col, 0);

    lv_label_set_text(s_l_near, fast > -50 ? "very close - within a few metres"
                              : fast > -65 ? "close - same room or next to it"
                              : fast > -80 ? "nearby"
                                           : "far, or behind walls");

    int pct = (fast + 100) * 100 / 70;
    pct = pct < 0 ? 0 : pct > 100 ? 100 : pct;
    lv_bar_set_value(s_l_bar, pct, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(s_l_bar, col, LV_PART_INDICATOR);

    lv_chart_set_all_values(s_l_chart, s_l_ser, LV_CHART_POINT_NONE);
    const int first = L.n > SV_LOCATE_HIST ? L.n - SV_LOCATE_HIST : 0;
    for (int i = first; i < L.n; i++) {
        lv_chart_set_next_value(s_l_chart, s_l_ser, L.rssi[i]);
    }
    lv_chart_refresh(s_l_chart);

    snprintf(b, sizeof(b), "best %d dBm  |  %d readings\nlast %lu.%lus ago",
             (int)L.best, L.n, (unsigned long)(L.last_age_ms / 1000),
             (unsigned long)((L.last_age_ms % 1000) / 100));
    lv_label_set_text(s_l_info, b);
}

static void locate_gone(lv_event_t *e)
{
    (void)e;
    s_l_rssi = s_l_trend = s_l_near = s_l_info = s_l_bar = s_l_chart = NULL;
    s_l_ser = NULL;
    if (s_l_timer) {
        lv_timer_delete(s_l_timer);
        s_l_timer = NULL;
    }
    sv_radio_unfocus();
}

void sv_ui_locate_open(const uint8_t mac[6], uint8_t src)
{
    sv_hit_t h;
    if (!sv_detect_get(mac, src, &h)) {
        return;
    }
    lv_obj_t *c = tds3_nav_open("Locate");
    lv_obj_add_event_cb(lv_obj_get_parent(c), locate_gone, LV_EVENT_DELETE, NULL);
    lv_obj_set_style_pad_row(c, 4, 0);

    lv_obj_t *who = lv_label_create(c);
    lv_obj_set_width(who, lv_pct(100));
    one_line(who);
    lv_obj_set_style_text_color(who, tds3_col(TH->accent), 0);
    lv_label_set_text(who, h.label);

    s_l_rssi = lv_label_create(c);
    lv_obj_set_style_text_font(s_l_rssi, &lv_font_montserrat_40, 0);
    lv_label_set_text(s_l_rssi, "--");

    s_l_trend = lv_label_create(c);
    lv_obj_set_style_text_font(s_l_trend, &lv_font_montserrat_28, 0);
    lv_label_set_text(s_l_trend, "");

    s_l_near = lv_label_create(c);
    lv_obj_set_width(s_l_near, lv_pct(100));
    lv_label_set_long_mode(s_l_near, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_font(s_l_near, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(s_l_near, tds3_col(TH->text), 0);

    s_l_bar = lv_bar_create(c);
    lv_obj_set_size(s_l_bar, lv_pct(100), 12);
    lv_bar_set_range(s_l_bar, 0, 100);
    lv_obj_set_style_bg_color(s_l_bar, tds3_col(TH->border2), LV_PART_MAIN);

    s_l_chart = lv_chart_create(c);
    lv_obj_set_size(s_l_chart, lv_pct(100), 70);
    lv_chart_set_type(s_l_chart, LV_CHART_TYPE_LINE);
    lv_chart_set_point_count(s_l_chart, SV_LOCATE_HIST);
    lv_chart_set_range(s_l_chart, LV_CHART_AXIS_PRIMARY_Y, -100, -25);
    lv_chart_set_update_mode(s_l_chart, LV_CHART_UPDATE_MODE_SHIFT);
    lv_chart_set_div_line_count(s_l_chart, 3, 0);
    lv_obj_set_style_bg_color(s_l_chart, tds3_col(TH->panel), 0);
    lv_obj_set_style_border_color(s_l_chart, tds3_col(TH->border), 0);
    lv_obj_set_style_line_color(s_l_chart, tds3_col(TH->border2), LV_PART_MAIN);
    lv_obj_set_style_size(s_l_chart, 0, 0, LV_PART_INDICATOR);
    lv_obj_set_style_pad_all(s_l_chart, 2, 0);
    s_l_ser = lv_chart_add_series(s_l_chart, tds3_col(TH->accent),
                                  LV_CHART_AXIS_PRIMARY_Y);

    s_l_info = lv_label_create(c);
    lv_obj_set_width(s_l_info, lv_pct(100));
    lv_label_set_long_mode(s_l_info, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_font(s_l_info, &lv_font_montserrat_10, 0);
    lv_obj_set_style_text_color(s_l_info, tds3_col(TH->muted), 0);

    lv_obj_t *tip = tds3_w_card_text(c, "How to hunt", TDS3_IC_SIGNAL);
    lv_label_set_text(tip,
        "Walk slowly and watch the trend, not the number. Turn a full circle "
        "in place: your body blocks the signal, so the weakest direction is "
        "behind you and the device is the other way. A reading that stops "
        "coming means it went quiet or you walked out of range.");
    if (h.src != SV_SRC_BLE) {
        lv_obj_t *n = tds3_w_label(c);
        lv_obj_set_style_text_color(n, tds3_col(TH->muted), 0);
        lv_label_set_text(n, "While this page is open the Wi-Fi radio stays on "
                             "this device's channel. Other channels are not "
                             "swept until you leave.");
    }

    sv_radio_focus(h.mac, h.src, h.channel);
    s_l_timer = lv_timer_create(locate_tick, 250, NULL);
    locate_tick(NULL);
}

void sv_ui_catalog_open(void)
{
    lv_obj_t *c = tds3_nav_open("What it looks for");

    lv_obj_t *l = tds3_w_card_text(c, "How detection works", TDS3_IC_READER);
    char b[400];
    snprintf(b, sizeof(b),
             "%d catalogue rules plus the vendor database. Assigned identifiers "
             "(the maker's OUI, a Bluetooth company ID, a registered service "
             "UUID, a decoded Remote ID) count as strong evidence. Names and "
             "SSIDs are free text anyone can set, so they count as weak. Two "
             "kinds of evidence agreeing raise the confidence.",
             sv_rule_count());
    lv_label_set_text(l, b);

    lv_obj_t *lim = tds3_w_card_text(c, "What it cannot see", TDS3_IC_ALERT);
    lv_label_set_text(lim,
        "This radio is 2.4 GHz only: a camera that talks only on 5 GHz is "
        "invisible to it. Wired cameras, cellular-only devices and anything "
        "switched off do not transmit anything to hear. Nothing found does "
        "not mean nothing is there.");

    for (int k = 1; k < SV_CAT_COUNT; k++) {
        lv_obj_t *t = tds3_w_card_text(c, sv_cat_name(k), cat_icon(k));
        lv_label_set_text(t, sv_cat_blurb(k));
    }
}

#define SL_KEY 12

static bool s_sl_up;
static slv_t s_slv;
static char  s_sl_keys[SLV_GROUPS][SL_KEY];

static void sleep_group_key(char *b, size_t n, const sv_hit_t *h)
{
    if (h->env_id[0]) {
        snprintf(b, n, "%s", h->env_id);
    } else {
        snprintf(b, n, "~%u", (unsigned)h->ctx_first);
    }
}

static void sleep_group_name(char *b, size_t n, const char *key)
{
    if (key[0] == '~') {
        const uint8_t ctx = (uint8_t)atoi(key + 1);
        snprintf(b, n, "%s", ctx == SV_CTX_WALK    ? "WALKING"
                           : ctx == SV_CTX_DRIVE ? "DRIVING"
                                                 : "UNKNOWN PLACE");
        return;
    }
    sv_env_entry_t envs[SV_ENV_MAX];
    sv_radio_env_lock();
    const int ne = sv_env_list(envs, SV_ENV_MAX);
    sv_radio_env_unlock();
    for (int i = 0; i < ne; i++) {
        if (strcmp(envs[i].id, key) == 0 && envs[i].name[0]) {
            snprintf(b, n, "%s", envs[i].name);
            return;
        }
    }
    seg_env_t se;
    if (sv_seg_env_get((uint32_t)strtoul(key, NULL, 16), &se) && se.name[0]) {
        snprintf(b, n, "%s", se.name);
        return;
    }
    snprintf(b, n, "PLACE %s", key);
}

static void sleep_refresh(void)
{
    if (!s_sl_up) {
        return;
    }
    slv_t *v = &s_slv;
    memset(v, 0, sizeof(*v));

    if (!sv_clock_now(v->time, sizeof(v->time), "%H:%M")) {
        v->time[0] = 0;
    }
    char d[20];
    if (!sv_clock_now(d, sizeof(d), "%a %b %d")) {
        snprintf(d, sizeof(d), "no clock yet");
    }
    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);
    snprintf(v->info, sizeof(v->info), "%s  |  %s", d, gps_word(g.state));
    place_title(v->place, sizeof(v->place));

    sv_counts_t c;
    sv_detect_counts_in(&c, 0, SV_SCOPE_SESSION);
    v->here = c.active;
    v->seen = c.total;
    v->seen_min = c.at_least;
    v->scanning = sv_radio_scanning();

    uint16_t by_cat[SLV_GROUPS][SV_CAT_COUNT], here_cat[SLV_GROUPS][SV_CAT_COUNT];
    memset(by_cat, 0, sizeof(by_cat));
    memset(here_cat, 0, sizeof(here_cat));
    const int n = sv_detect_copy(s_rows, SV_HITS_MAX, SV_CAT_NONE, 0,
                                 SV_SCOPE_SESSION, SV_SORT_RECENT);
    const uint32_t now = (uint32_t)(esp_timer_get_time() / 1000000);
    int ng = 0;
    for (int i = 0; i < n; i++) {
        const sv_hit_t *h = &s_rows[i];
        char key[SL_KEY];
        sleep_group_key(key, sizeof(key), h);
        int gi = 0;
        while (gi < ng && strcmp(s_sl_keys[gi], key) != 0) {
            gi++;
        }
        if (gi == ng) {
            if (ng == SLV_GROUPS) {
                gi = SLV_GROUPS - 1;
            } else {
                snprintf(s_sl_keys[ng], SL_KEY, "%s", key);
                ng++;
            }
        }
        const uint8_t k = h->cat < SV_CAT_COUNT ? h->cat : 0;
        const bool here = now - h->last_s <= SV_ACTIVE_S;
        by_cat[gi][k]++;
        v->groups[gi].total++;
        if (here) {
            here_cat[gi][k]++;
            v->groups[gi].here++;
        }
    }
    v->ngroups = (uint8_t)ng;
    for (int gi = 0; gi < ng; gi++) {
        slv_group_t *gp = &v->groups[gi];
        sleep_group_name(gp->name, sizeof(gp->name), s_sl_keys[gi]);
        for (size_t i = 0; i < sizeof(k_home_order) && gp->ncells < SLV_CELLS; i++) {
            const uint8_t k = k_home_order[i];
            if (by_cat[gi][k]) {
                gp->cells[gp->ncells++] = (slv_cell_t){
                    (uint8_t)cat_icon(k), by_cat[gi][k], here_cat[gi][k] > 0 };
            }
        }
    }
    sv_sleepui_paint(v);
}

static void sleep_gone(lv_event_t *e)
{
    (void)e;
    s_sl_up = false;
    sv_sleepui_gone();
}

void sv_ui_sleep_build(lv_obj_t *veil)
{
    sv_sleepui_build(veil);
    lv_obj_add_event_cb(veil, sleep_gone, LV_EVENT_DELETE, NULL);
    s_sl_up = true;
    sleep_refresh();
}

static volatile bool s_alert_pending;
static volatile uint16_t s_alert_count;
static sv_hit_t s_alert_hit;
static lv_obj_t *s_toast;
static lv_timer_t *s_toast_timer;

static void on_alert(const sv_hit_t *h)
{
    s_alert_hit = *h;
    s_alert_count++;
    s_alert_pending = true;
}

static void toast_close(lv_timer_t *t)
{
    (void)t;
    if (s_toast) {
        lv_obj_delete(s_toast);
        s_toast = NULL;
    }
    s_toast_timer = NULL;
}

static void toast_clicked(lv_event_t *e)
{
    const target_t *t = lv_event_get_user_data(e);
    if (s_toast_timer) {
        lv_timer_delete(s_toast_timer);
    }
    toast_close(NULL);
    sv_ui_detail_open(t->mac, t->src);
}

static bool s_toast_alert;

static void env_toast(void)
{
    seg_event_rec_t ev, last = { 0 };
    bool any = false;
    while (sv_seg_event(&ev)) {
        last = ev;
        any = true;
    }
    if (!any || tds3_sleep_asleep() || (s_toast && s_toast_alert)) {
        return;
    }
    char b[80];
    char nm[SEG_ENV_NAME + 12];
    if (last.name[0]) {
        snprintf(nm, sizeof(nm), "%s", last.name);
    } else {
        snprintf(nm, sizeof(nm), "%08lX", (unsigned long)last.env_id);
    }
    switch (last.ev) {
    case SEG_EV_DRIVE:   snprintf(b, sizeof(b), "Driving\nnew environment"); break;
    case SEG_EV_WALK:    snprintf(b, sizeof(b), "Walking\nnew environment"); break;
    case SEG_EV_ARRIVED: snprintf(b, sizeof(b), "Stopped\nworking out where"); break;
    case SEG_EV_KNOWN:
        snprintf(b, sizeof(b), "Back at %s\nvisit %u", nm, (unsigned)last.visits + 1);
        break;
    case SEG_EV_NEW:     snprintf(b, sizeof(b), "New environment\n%s", nm); break;
    case SEG_EV_AREA:    snprintf(b, sizeof(b), "%s\nis an area, not one place", nm); break;
    default: return;
    }
    if (s_toast_timer) {
        lv_timer_delete(s_toast_timer);
        s_toast_timer = NULL;
    }
    if (s_toast) {
        lv_obj_delete(s_toast);
    }
    s_toast = lv_obj_create(lv_layer_top());
    s_toast_alert = false;
    lv_obj_set_width(s_toast, TDS3_LCD_H_RES - 8);
    lv_obj_set_height(s_toast, LV_SIZE_CONTENT);
    lv_obj_align(s_toast, LV_ALIGN_TOP_MID, 0, 38 + TDS3_STATUSBAR_H);
    lv_obj_set_style_bg_color(s_toast, tds3_col(TH->accent), 0);
    lv_obj_set_style_radius(s_toast, 8, 0);
    lv_obj_set_style_border_width(s_toast, 2, 0);
    lv_obj_set_style_border_color(s_toast, tds3_col(TH->border), 0);
    lv_obj_set_style_pad_all(s_toast, 6, 0);
    lv_obj_remove_flag(s_toast, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_t *l = lv_label_create(s_toast);
    lv_label_set_text(l, b);
    lv_obj_set_width(l, lv_pct(100));
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(l, tds3_col(TH->on_accent), 0);
    s_toast_timer = lv_timer_create(toast_close, 4000, NULL);
    lv_timer_set_repeat_count(s_toast_timer, 1);
}

static void alert_tick(lv_timer_t *t)
{
    (void)t;
    home_refresh();
    sleep_refresh();
    if (!s_alert_pending) {
        env_toast();
        return;
    }
    s_alert_pending = false;
    const sv_hit_t h = s_alert_hit;
    const uint16_t n = s_alert_count;
    s_alert_count = 0;

    if (tds3_sleep_asleep()) {
        return;
    }

    if (s_toast_timer) {
        lv_timer_delete(s_toast_timer);
        s_toast_timer = NULL;
    }
    if (s_toast) {
        lv_obj_delete(s_toast);
    }
    s_toast = lv_button_create(lv_layer_top());
    s_toast_alert = true;
    lv_obj_set_width(s_toast, TDS3_LCD_H_RES - 8);
    lv_obj_set_height(s_toast, LV_SIZE_CONTENT);
    lv_obj_align(s_toast, LV_ALIGN_TOP_MID, 0, 38 + TDS3_STATUSBAR_H);
    lv_obj_set_style_bg_color(s_toast, conf_col(h.conf), 0);
    lv_obj_set_style_radius(s_toast, 8, 0);
    lv_obj_set_style_border_width(s_toast, 2, 0);
    lv_obj_set_style_border_color(s_toast, tds3_col(TH->border), 0);
    lv_obj_set_style_pad_all(s_toast, 6, 0);
    lv_obj_add_event_cb(s_toast, toast_clicked, LV_EVENT_CLICKED,
                        target_keep(h.mac, h.src));

    char b[96];
    if (n > 1) {
        snprintf(b, sizeof(b), "%u new detections\n%s: %s", (unsigned)n,
                 sv_cat_short(h.cat), h.label);
    } else {
        snprintf(b, sizeof(b), "%s %u%%\n%s", sv_cat_name(h.cat),
                 (unsigned)h.conf, h.label);
    }
    lv_obj_t *l = lv_label_create(s_toast);
    lv_label_set_text(l, b);
    lv_obj_set_width(l, lv_pct(100));
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(l, tds3_col(TH->on_accent), 0);

    s_toast_timer = lv_timer_create(toast_close, 5000, NULL);
    lv_timer_set_repeat_count(s_toast_timer, 1);
}

void sv_ui_init(void)
{

    sv_detect_set_alert_cb(on_alert, 60);
    lv_timer_create(alert_tick, 1000, NULL);
}
