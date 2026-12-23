#include "tds3_scan.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"

#include "cluster_proto.h"
#include "tds3_link.h"
#include "tds3_nav.h"
#include "tds3_scantimer.h"
#include "tds3_settings.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

static const char *TAG = "tds3_scan";

#define TH tds3_theme()

#define ADV_ETA_S  95

static uint8_t s_mode = NODE_SCAN_CONTINUOUS;

static void note(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static const uint16_t k_durations[] = { 60, 120, 300, 600, 1200, 1800 };
#define N_DURATIONS ((int)(sizeof(k_durations) / sizeof(k_durations[0])))

static void duration_text(uint16_t secs, char *out, size_t n)
{
    if (secs < 60) {
        snprintf(out, n, "%u s", (unsigned)secs);
    } else if (secs % 60 == 0) {
        snprintf(out, n, "%u min", (unsigned)(secs / 60));
    } else {
        snprintf(out, n, "%u:%02u", (unsigned)(secs / 60), (unsigned)(secs % 60));
    }
}

uint32_t tds3_scan_eta_s(uint8_t mode)
{
    const tds3_settings_t *st = tds3_settings();
    switch (mode) {
    case NODE_SCAN_ADV:
        return ADV_ETA_S;
    case NODE_SCAN_TIMED:
    case NODE_SCAN_TARGETED:
        return st->scan_secs ? st->scan_secs : k_durations[2];
    default:
        return 0;
    }
}

static void plan_from_settings(node_plan_t *p, uint8_t mode)
{
    const tds3_settings_t *st = tds3_settings();
    memset(p, 0, sizeof(*p));
    p->mode = mode;

    if (mode == NODE_SCAN_TARGETED) {
        p->dwell_ms = st->scan_dwell_ms;
        p->ble_every = st->scan_ble_every;
        p->chan_mask = st->scan_chan_mask;
    }
    if (mode == NODE_SCAN_TIMED || mode == NODE_SCAN_TARGETED) {
        p->secs = st->scan_secs ? st->scan_secs : k_durations[2];
    }
}

void tds3_scan_push_plan(void)
{
    node_plan_t p;
    plan_from_settings(&p, s_mode);
    tds3_link_send_plan(&p);
}

static void start_mode(uint8_t mode)
{
    node_plan_t p;
    plan_from_settings(&p, mode);

    if (tds3_link_send_plan(&p) != ESP_OK) {
        tds3_ui_set_status("Radio not ready - scan not started");
        return;
    }
    s_mode = mode;

    tds3_scan_set(true);
    tds3_link_send_cmd(NODE_CMD_SCAN_EN, 1);

    const uint32_t eta = tds3_scan_eta_s(mode);
    if (eta) {
        tds3_scantimer_start(eta, NULL);
    } else {
        tds3_scantimer_stop();
    }

    ESP_LOGI(TAG, "started mode %u, eta %us", (unsigned)mode, (unsigned)eta);
    tds3_ui_set_status(mode == NODE_SCAN_ADV      ? "Adv scan running"
                     : mode == NODE_SCAN_TIMED    ? "Timed scan running"
                     : mode == NODE_SCAN_TARGETED ? "Targeted scan running"
                                                  : "Scanning on");
}

static void stop_all(void)
{
    s_mode = NODE_SCAN_CONTINUOUS;
    node_plan_t p;
    plan_from_settings(&p, NODE_SCAN_CONTINUOUS);
    tds3_link_send_plan(&p);

    tds3_scan_set(false);
    tds3_link_send_cmd(NODE_CMD_SCAN_EN, 0);
    tds3_scantimer_stop();
    tds3_ui_set_status("Scanning off");
}

static lv_obj_t   *s_adv_count;
static lv_timer_t *s_adv_tick;

static void adv_render(void)
{
    if (!s_adv_count) {
        return;
    }
    char buf[24];
    const uint32_t left = tds3_scantimer_left();
    if (!tds3_scantimer_active()) {
        snprintf(buf, sizeof(buf), "ready");
    } else {
        snprintf(buf, sizeof(buf), "%u:%02u",
                 (unsigned)(left / 60), (unsigned)(left % 60));
    }
    lv_label_set_text(s_adv_count, buf);
}

static void adv_tick(lv_timer_t *t)
{
    (void)t;
    adv_render();
}

static void adv_gone(lv_event_t *e)
{
    (void)e;
    if (s_adv_tick) {
        lv_timer_delete(s_adv_tick);
        s_adv_tick = NULL;
    }
    s_adv_count = NULL;
}

static void adv_start(lv_event_t *e)
{
    (void)e;
    start_mode(NODE_SCAN_ADV);
    adv_render();
}

static void adv_stop(lv_event_t *e)
{
    (void)e;
    stop_all();
    adv_render();
}

void tds3_scan_adv_open(void)
{
    lv_obj_t *c = tds3_nav_open("Adv scan");
    lv_obj_add_event_cb(lv_obj_get_parent(c), adv_gone, LV_EVENT_DELETE, NULL);

    lv_obj_t *card = tds3_w_card(c, "Deep pass", TDS3_IC_SCAN);

    s_adv_count = lv_label_create(card);
    lv_obj_set_style_text_color(s_adv_count, tds3_col(TH->accent), 0);
    lv_obj_set_style_text_font(s_adv_count, &lv_font_montserrat_14, 0);
    lv_label_set_text(s_adv_count, "ready");
    adv_render();

    note(card, "Several active sweeps per channel across the whole band, then "
               "a stop. This is the same pass the SniffCheck stick runs, with "
               "the same budget, so the two are comparable.");

    char eta[40];
    snprintf(eta, sizeof(eta), "about %u seconds", (unsigned)ADV_ETA_S);
    tds3_w_row(card, "expected", eta, tds3_col(TH->text));

    if (tds3_scantimer_active()) {
        tds3_w_button(c, "Stop", tds3_col(TH->bad), adv_stop, NULL);
    } else {
        tds3_w_button(c, "Start Adv scan", tds3_col(TH->accent), adv_start, NULL);
    }

    note(c, "The countdown stays on screen while you use the rest of the "
            "device. It clears when the node says the pass is done, not when "
            "the clock runs out - a pass still finishing is not a pass over.");

    s_adv_tick = lv_timer_create(adv_tick, 500, NULL);
}

static void duration_pick(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= N_DURATIONS) {
        return;
    }
    tds3_settings()->scan_secs = k_durations[i];
    tds3_settings_save();
    tds3_nav_reopen(tds3_scan_timed_open);
}

static void duration_pick_targeted(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= N_DURATIONS) {
        return;
    }
    tds3_settings()->scan_secs = k_durations[i];
    tds3_settings_save();
    tds3_nav_reopen(tds3_scan_targeted_open);
}

static void timed_start(lv_event_t *e)
{
    (void)e;
    start_mode(NODE_SCAN_TIMED);
    tds3_nav_back();
}

static void timed_stop(lv_event_t *e)
{
    (void)e;
    stop_all();
    tds3_nav_reopen(tds3_scan_timed_open);
}

void tds3_scan_timed_open(void)
{
    lv_obj_t *c = tds3_nav_open("Timed scan");
    const uint16_t chosen = tds3_settings()->scan_secs
                          ? tds3_settings()->scan_secs : k_durations[2];

    lv_obj_t *card = tds3_w_card(c, "How long", TDS3_IC_ROTATE);
    char v[24];
    duration_text(chosen, v, sizeof(v));
    tds3_w_row(card, "run for", v, tds3_col(TH->accent));
    note(card, "A normal sweep, repeated until the time is up, then the node "
               "stops itself. For leaving it running while you walk a building "
               "without having to remember to come back and stop it.");

    for (int i = 0; i < N_DURATIONS; i++) {
        duration_text(k_durations[i], v, sizeof(v));
        tds3_w_button(c, v,
                      tds3_col(k_durations[i] == chosen ? TH->accent
                                                        : TH->panel_alt),
                      duration_pick, (void *)(intptr_t)i);
    }

    if (tds3_scantimer_active()) {
        tds3_w_button(c, "Stop", tds3_col(TH->bad), timed_stop, NULL);
    } else {
        tds3_w_button(c, "Start", tds3_col(TH->good), timed_start, NULL);
    }
}

static const uint16_t k_dwells[] = { 40, 80, 120, 250, 500 };
#define N_DWELLS ((int)(sizeof(k_dwells) / sizeof(k_dwells[0])))

static void chan_toggled(lv_event_t *e)
{
    const int ch = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_settings_t *st = tds3_settings();
    st->scan_chan_mask ^= (uint16_t)(1u << ch);
    tds3_settings_save();

}

static void band5_toggled(lv_event_t *e)
{
    lv_obj_t *sw = lv_event_get_target(e);
    tds3_settings_t *st = tds3_settings();
    if (lv_obj_has_state(sw, LV_STATE_CHECKED)) {
        st->scan_chan_mask |= TDS3_SCAN_CH_5G;
    } else {
        st->scan_chan_mask &= (uint16_t)~TDS3_SCAN_CH_5G;
    }
    tds3_settings_save();
}

static void dwell_pick(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_settings()->scan_dwell_ms = k_dwells[i];
    tds3_settings_save();
    tds3_nav_reopen(tds3_scan_targeted_open);
}

static void ble_every_pick(lv_event_t *e)
{
    const int n = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_settings()->scan_ble_every = (uint8_t)n;
    tds3_settings_save();
    tds3_nav_reopen(tds3_scan_targeted_open);
}

static void targeted_start(lv_event_t *e)
{
    (void)e;
    start_mode(NODE_SCAN_TARGETED);
    tds3_nav_back();
}

static void targeted_stop(lv_event_t *e)
{
    (void)e;
    stop_all();
    tds3_nav_reopen(tds3_scan_targeted_open);
}

static lv_obj_t *chan_grid(lv_obj_t *parent)
{
    lv_obj_t *row = lv_obj_create(parent);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_set_style_pad_row(row, 4, 0);
    lv_obj_set_style_pad_column(row, 4, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW_WRAP);
    return row;
}

void tds3_scan_targeted_open(void)
{
    lv_obj_t *c = tds3_nav_open("Targeted scan");
    tds3_settings_t *st = tds3_settings();
    char v[32];

    lv_obj_t *cc = tds3_w_card(c, "Channels", TDS3_IC_WIFI);
    lv_obj_t *grid = chan_grid(cc);
    for (int ch = 1; ch <= 14; ch++) {
        lv_obj_t *b = lv_button_create(grid);
        lv_obj_set_size(b, 28, 28);
        lv_obj_set_style_radius(b, 6, 0);
        lv_obj_set_style_pad_all(b, 0, 0);
        lv_obj_set_style_bg_color(b, tds3_col(TH->panel_alt), 0);
        lv_obj_set_style_bg_color(b, tds3_col(TH->accent), LV_STATE_CHECKED);
        lv_obj_set_style_border_width(b, 1, 0);
        lv_obj_set_style_border_color(b, tds3_col(TH->border), 0);
        lv_obj_set_style_shadow_width(b, 0, 0);
        lv_obj_add_flag(b, LV_OBJ_FLAG_CHECKABLE);
        if (st->scan_chan_mask & (1u << ch)) {
            lv_obj_add_state(b, LV_STATE_CHECKED);
        }
        lv_obj_add_event_cb(b, chan_toggled, LV_EVENT_VALUE_CHANGED,
                            (void *)(intptr_t)ch);

        lv_obj_t *l = lv_label_create(b);
        snprintf(v, sizeof(v), "%d", ch);
        lv_label_set_text(l, v);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_10, 0);
        lv_obj_set_style_text_color(l, tds3_col(TH->text), 0);
        lv_obj_center(l);
    }

    lv_obj_t *b5row = lv_obj_create(cc);
    lv_obj_set_width(b5row, lv_pct(100));
    lv_obj_set_height(b5row, 30);
    lv_obj_set_style_bg_opa(b5row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(b5row, 0, 0);
    lv_obj_set_style_pad_all(b5row, 0, 0);
    lv_obj_remove_flag(b5row, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *b5l = lv_label_create(b5row);
    lv_label_set_text(b5l, "5 GHz too");
    lv_obj_set_style_text_color(b5l, tds3_col(TH->text), 0);
    tds3_w_fit(b5l, TDS3_ROW_W - 56);
    lv_obj_align(b5l, LV_ALIGN_LEFT_MID, 0, 0);

    lv_obj_t *b5 = lv_switch_create(b5row);
    lv_obj_set_size(b5, 50, 28);
    lv_obj_align(b5, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_obj_set_style_bg_color(b5, tds3_col(TH->border), LV_PART_MAIN);
    lv_obj_set_style_bg_color(b5, tds3_col(TH->accent),
                              LV_PART_INDICATOR | LV_STATE_CHECKED);
    if (st->scan_chan_mask & TDS3_SCAN_CH_5G) {
        lv_obj_add_state(b5, LV_STATE_CHECKED);
    }
    lv_obj_add_event_cb(b5, band5_toggled, LV_EVENT_VALUE_CHANGED, NULL);

    note(cc, "Nothing selected means every channel. The 5 GHz switch adds a "
             "full sweep of that band - its channels are not a fixed list, so "
             "they are not pickable one by one.");

    lv_obj_t *dc = tds3_w_card(c, "Dwell per channel", TDS3_IC_SIGNAL);
    snprintf(v, sizeof(v), "%u ms",
             (unsigned)(st->scan_dwell_ms ? st->scan_dwell_ms : 80));
    tds3_w_row(dc, "listening", v, tds3_col(TH->accent));
    lv_obj_t *dgrid = chan_grid(dc);
    for (int i = 0; i < N_DWELLS; i++) {
        lv_obj_t *b = lv_button_create(dgrid);
        lv_obj_set_size(b, 44, 28);
        lv_obj_set_style_radius(b, 6, 0);
        lv_obj_set_style_pad_all(b, 0, 0);
        lv_obj_set_style_shadow_width(b, 0, 0);
        lv_obj_set_style_bg_color(b, tds3_col(k_dwells[i] == st->scan_dwell_ms
                                              ? TH->accent : TH->panel_alt), 0);
        lv_obj_add_event_cb(b, dwell_pick, LV_EVENT_CLICKED,
                            (void *)(intptr_t)i);
        lv_obj_t *l = lv_label_create(b);
        snprintf(v, sizeof(v), "%u", (unsigned)k_dwells[i]);
        lv_label_set_text(l, v);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_10, 0);
        lv_obj_set_style_text_color(l, tds3_col(TH->text), 0);
        lv_obj_center(l);
    }
    note(dc, "Longer dwell hears quieter and less frequent beacons on the "
             "channels you picked, at the cost of covering fewer of them per "
             "minute.");

    lv_obj_t *bc = tds3_w_card(c, "Bluetooth", TDS3_IC_BLE);
    const uint8_t every = st->scan_ble_every ? st->scan_ble_every : 1;
    if (every == 1) {
        tds3_w_row(bc, "scanned", "every pass", tds3_col(TH->accent));
    } else {
        snprintf(v, sizeof(v), "every %u", (unsigned)every);
        tds3_w_row(bc, "scanned", v, tds3_col(TH->accent));
    }
    lv_obj_t *bgrid = chan_grid(bc);
    for (int n = 1; n <= 6; n++) {
        lv_obj_t *b = lv_button_create(bgrid);
        lv_obj_set_size(b, 32, 28);
        lv_obj_set_style_radius(b, 6, 0);
        lv_obj_set_style_pad_all(b, 0, 0);
        lv_obj_set_style_shadow_width(b, 0, 0);
        lv_obj_set_style_bg_color(b, tds3_col(n == every ? TH->accent
                                                         : TH->panel_alt), 0);
        lv_obj_add_event_cb(b, ble_every_pick, LV_EVENT_CLICKED,
                            (void *)(intptr_t)n);
        lv_obj_t *l = lv_label_create(b);
        snprintf(v, sizeof(v), "%d", n);
        lv_label_set_text(l, v);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_10, 0);
        lv_obj_set_style_text_color(l, tds3_col(TH->text), 0);
        lv_obj_center(l);
    }
    note(bc, "A BLE window is four seconds the radio is not on your channels. "
             "Running it every second or third pass is what buys a narrow scan "
             "its dwell.");

    lv_obj_t *tc = tds3_w_card(c, "How long", TDS3_IC_ROTATE);
    const uint16_t chosen = st->scan_secs ? st->scan_secs : k_durations[2];
    duration_text(chosen, v, sizeof(v));
    tds3_w_row(tc, "run for", v, tds3_col(TH->accent));
    lv_obj_t *tgrid = chan_grid(tc);
    for (int i = 0; i < N_DURATIONS; i++) {
        lv_obj_t *b = lv_button_create(tgrid);
        lv_obj_set_size(b, 44, 28);
        lv_obj_set_style_radius(b, 6, 0);
        lv_obj_set_style_pad_all(b, 0, 0);
        lv_obj_set_style_shadow_width(b, 0, 0);
        lv_obj_set_style_bg_color(b, tds3_col(k_durations[i] == chosen
                                              ? TH->accent : TH->panel_alt), 0);
        lv_obj_add_event_cb(b, duration_pick_targeted, LV_EVENT_CLICKED,
                            (void *)(intptr_t)i);
        lv_obj_t *l = lv_label_create(b);
        duration_text(k_durations[i], v, sizeof(v));
        lv_label_set_text(l, v);
        lv_obj_set_style_text_font(l, &lv_font_montserrat_10, 0);
        lv_obj_set_style_text_color(l, tds3_col(TH->text), 0);
        lv_obj_center(l);
    }

    if (tds3_scantimer_active()) {
        tds3_w_button(c, "Stop", tds3_col(TH->bad), targeted_stop, NULL);
    } else {
        tds3_w_button(c, "Start", tds3_col(TH->good), targeted_start, NULL);
    }
}

static void go_adv(lv_event_t *e)      { (void)e; tds3_scan_adv_open(); }
static void go_timed(lv_event_t *e)    { (void)e; tds3_scan_timed_open(); }
static void go_targeted(lv_event_t *e) { (void)e; tds3_scan_targeted_open(); }

static void cont_toggle(lv_event_t *e)
{
    (void)e;
    if (tds3_scan_wanted()) {
        stop_all();
    } else {
        start_mode(NODE_SCAN_CONTINUOUS);
    }
    tds3_nav_reopen(tds3_scan_page_open);
}

void tds3_scan_page_open(void)
{
    lv_obj_t *c = tds3_nav_open("Scan");
    const bool on = tds3_scan_wanted();

    lv_obj_t *ctl = tds3_w_card(c, on ? "Scanning" : "Not scanning",
                                TDS3_IC_SCAN);
    tds3_w_button(ctl, on ? "Stop scanning" : "Start scanning",
                  tds3_col(on ? TH->bad : TH->accent), cont_toggle, NULL);

    note(ctl, "Off by default. The node stays idle until you ask. Scanning at "
              "boot is in Settings.");

    char sub[56];
    snprintf(sub, sizeof(sub), "one deep pass, about %u s", (unsigned)ADV_ETA_S);
    tds3_w_tile(c, TDS3_IC_SCAN, "Adv scan", sub, go_adv, NULL);

    const tds3_settings_t *st = tds3_settings();
    char dur[24];
    duration_text(st->scan_secs ? st->scan_secs : k_durations[2],
                  dur, sizeof(dur));
    snprintf(sub, sizeof(sub), "normal sweeps for %s", dur);
    tds3_w_tile(c, TDS3_IC_ROTATE, "Timed scan", sub, go_timed, NULL);

    if (st->scan_chan_mask & 0x7FFEu) {
        int n = 0;
        for (int ch = 1; ch <= 14; ch++) {
            n += (st->scan_chan_mask & (1u << ch)) ? 1 : 0;
        }
        snprintf(sub, sizeof(sub), "%d channel%s, %u ms dwell", n,
                 n == 1 ? "" : "s",
                 (unsigned)(st->scan_dwell_ms ? st->scan_dwell_ms : 80));
    } else {
        snprintf(sub, sizeof(sub), "pick channels, dwell and BLE rate");
    }
    tds3_w_tile(c, TDS3_IC_SIGNAL, "Targeted scan", sub, go_targeted, NULL);

    note(c, "Results are in Data and on the RF Environment summary. This page "
            "is only about how to look.");
}
