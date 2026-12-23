#include "tds3_statusbar.h"

#include <stdio.h>
#include <string.h>

#include "lvgl.h"
#include "sv_clock.h"
#include "sv_motion.h"
#include "sv_radio.h"
#include "tds3_theme.h"
#include "tds3_ui.h"

#define TH tds3_theme()

static lv_obj_t *s_bar;
static lv_obj_t *s_time;
static lv_obj_t *s_gps;
static lv_obj_t *s_drift;
static lv_obj_t *s_wifi;
static lv_obj_t *s_batt;
static lv_obj_t *s_pct;
static lv_timer_t *s_timer;
static volatile bool s_radio_failed;

static int s_last_gps = -1, s_last_wifi = -1, s_last_pct = -2;
static int s_last_drift = -2;
static int s_batt_pct = -1;

void tds3_statusbar_set_radio_failed(bool failed)
{
    s_radio_failed = failed;
}

static int lipo_pct(uint32_t mv)
{
    static const struct { uint16_t mv; uint8_t pct; } k[] = {
        { 4200, 100 }, { 4150, 95 }, { 4110, 90 }, { 4080, 85 }, { 4020, 80 },
        { 3980, 70 }, { 3950, 60 }, { 3910, 50 }, { 3870, 40 }, { 3850, 30 },
        { 3840, 20 }, { 3820, 15 }, { 3800, 10 }, { 3750, 5 }, { 3600, 0 },
    };
    const int n = (int)(sizeof(k) / sizeof(k[0]));
    if (mv >= k[0].mv) {
        return 100;
    }
    for (int i = 1; i < n; i++) {
        if (mv >= k[i].mv) {
            const int span = k[i - 1].mv - k[i].mv;
            return k[i].pct + (int)(mv - k[i].mv) * (k[i - 1].pct - k[i].pct) / span;
        }
    }
    return 0;
}

static const char *batt_symbol(int pct)
{
    return pct >= 85 ? LV_SYMBOL_BATTERY_FULL
         : pct >= 60 ? LV_SYMBOL_BATTERY_3
         : pct >= 35 ? LV_SYMBOL_BATTERY_2
         : pct >= 10 ? LV_SYMBOL_BATTERY_1
                     : LV_SYMBOL_BATTERY_EMPTY;
}

static void refresh(lv_timer_t *t)
{
    (void)t;
    if (!s_bar) {
        return;
    }
    char b[32];
    if (!sv_clock_now(b, sizeof(b), "%H:%M")) {
        snprintf(b, sizeof(b), "--:--");
    }
    const char *cur = lv_label_get_text(s_time);
    if (!cur || strcmp(cur, b) != 0) {
        lv_label_set_text(s_time, b);
    }

    tds3_gps_snap_t g;
    tds3_ui_gps_snapshot(&g);
    const int gs = g.state == TDS3_GPS_FIX ? 2 : g.state == TDS3_GPS_SEARCHING ? 1 : 0;
    if (gs != s_last_gps) {
        s_last_gps = gs;
        lv_obj_set_style_text_color(s_gps, tds3_col(gs == 2 ? TH->good
                                                   : gs == 1 ? TH->warn : TH->bad), 0);
    }

    sv_motion_info_t mi;
    sv_motion_get(&mi);
    const int dm = gs == 2 && mi.drift_ok ? (int)mi.drift_m : -1;
    if (dm != s_last_drift) {
        s_last_drift = dm;
        if (dm < 0) {
            lv_obj_add_flag(s_drift, LV_OBJ_FLAG_HIDDEN);
        } else {
            if (dm > 999) {
                snprintf(b, sizeof(b), "~1km+");
            } else {
                snprintf(b, sizeof(b), "~%dm", dm);
            }
            lv_label_set_text(s_drift, b);
            lv_obj_set_style_text_color(s_drift, tds3_col(dm <= 10 ? TH->good
                                                         : dm <= 30 ? TH->warn
                                                                    : TH->bad), 0);
            lv_obj_remove_flag(s_drift, LV_OBJ_FLAG_HIDDEN);
        }
    }

    const int ws = s_radio_failed ? 0 : sv_radio_scanning() ? 2 : 1;
    if (ws != s_last_wifi) {
        s_last_wifi = ws;
        lv_obj_set_style_text_color(s_wifi, tds3_col(ws == 2 ? TH->good
                                                    : ws == 1 ? TH->warn : TH->bad), 0);
    }

    const tds3_health_t *h = tds3_ui_health();
    int pct = -1;
    if (h && h->batt_readable) {
        const int now = lipo_pct(h->batt_mv);
        s_batt_pct = s_batt_pct < 0 ? now : (s_batt_pct * 7 + now + 4) / 8;
        pct = s_batt_pct;
    } else {
        s_batt_pct = -1;
    }
    if (pct != s_last_pct) {
        s_last_pct = pct;
        if (pct < 0) {
            lv_label_set_text(s_batt, LV_SYMBOL_USB);
            lv_obj_set_style_text_color(s_batt, tds3_col(TH->text), 0);
            lv_obj_add_flag(s_pct, LV_OBJ_FLAG_HIDDEN);
        } else {
            const lv_color_t c = tds3_col(pct >= 35 ? TH->text : pct >= 15 ? TH->warn : TH->bad);
            lv_label_set_text(s_batt, batt_symbol(pct));
            lv_obj_set_style_text_color(s_batt, c, 0);
            snprintf(b, sizeof(b), "%d%%", pct);
            lv_label_set_text(s_pct, b);
            lv_obj_set_style_text_color(s_pct, c, 0);
            lv_obj_remove_flag(s_pct, LV_OBJ_FLAG_HIDDEN);
        }
    }
}

static lv_obj_t *glyph(lv_obj_t *parent, const char *sym)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, sym);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_12, 0);
    return l;
}

static void build(void)
{
    s_bar = lv_obj_create(lv_layer_top());
    lv_obj_set_size(s_bar, lv_pct(100), TDS3_STATUSBAR_H);
    lv_obj_align(s_bar, LV_ALIGN_TOP_MID, 0, 0);
    lv_obj_set_style_bg_color(s_bar, tds3_col(TH->panel), 0);
    lv_obj_set_style_bg_opa(s_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(s_bar, 0, 0);
    lv_obj_set_style_border_width(s_bar, 1, 0);
    lv_obj_set_style_border_side(s_bar, LV_BORDER_SIDE_BOTTOM, 0);
    lv_obj_set_style_border_color(s_bar, tds3_col(TH->border), 0);

    lv_obj_set_style_pad_hor(s_bar, 3, 0);
    lv_obj_set_style_pad_ver(s_bar, 0, 0);
    lv_obj_set_style_pad_column(s_bar, 4, 0);
    lv_obj_set_flex_flow(s_bar, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(s_bar, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);
    lv_obj_remove_flag(s_bar, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_remove_flag(s_bar, LV_OBJ_FLAG_CLICKABLE);

    s_time = lv_label_create(s_bar);
    lv_label_set_text(s_time, "--:--");
    lv_obj_set_style_text_font(s_time, &lv_font_montserrat_12, 0);
    lv_obj_set_style_text_color(s_time, tds3_col(TH->text), 0);
    lv_obj_set_flex_grow(s_time, 1);

    s_gps = glyph(s_bar, LV_SYMBOL_GPS);
    s_drift = lv_label_create(s_bar);
    lv_label_set_text(s_drift, "");
    lv_obj_set_style_text_font(s_drift, &lv_font_montserrat_10, 0);
    lv_obj_add_flag(s_drift, LV_OBJ_FLAG_HIDDEN);
    s_wifi = glyph(s_bar, LV_SYMBOL_WIFI);
    s_batt = glyph(s_bar, "");
    s_pct = lv_label_create(s_bar);
    lv_label_set_text(s_pct, "");
    lv_obj_set_style_text_font(s_pct, &lv_font_montserrat_10, 0);
    lv_obj_add_flag(s_pct, LV_OBJ_FLAG_HIDDEN);

    s_last_gps = s_last_wifi = -1;
    s_last_pct = -2;
    s_last_drift = -2;
    refresh(NULL);
}

void tds3_statusbar_init(void)
{
    if (s_bar) {
        return;
    }
    build();
    s_timer = lv_timer_create(refresh, 1000, NULL);
}

void tds3_statusbar_rebuild(void)
{
    if (s_bar) {
        lv_obj_delete(s_bar);
        s_bar = NULL;
    }
    build();
}
