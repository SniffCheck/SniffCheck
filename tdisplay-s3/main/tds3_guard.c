#include "tds3_guard.h"
#include "tds3_nav.h"
#include "tds3_popup.h"
#include "tds3_sentinel.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

#include <stdio.h>
#include <string.h>

#define TH tds3_theme()

static void guard_rebuild_async(void *unused);

static void muted(lv_obj_t *p, const char *text)
{
    lv_obj_t *l = tds3_w_label(p);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static void mac_str(char *out, size_t n, const uint8_t a[6], uint8_t pref)
{
    if (pref >= 6) {
        snprintf(out, n, "%02X:%02X:%02X:%02X:%02X:%02X",
                 a[0], a[1], a[2], a[3], a[4], a[5]);
    } else {

        snprintf(out, n, "%02X:%02X:%02X:xx:xx:xx", a[0], a[1], a[2]);
    }
}

static void hit_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    const tds3_hit_t *h = tds3_sentinel_hit_at(i);
    if (!h) {
        return;
    }
    const tds3_hit_t hit = *h;

    lv_obj_t *body = tds3_popup_open(hit.name);
    char v[48];

    lv_obj_t *card = tds3_w_card(body, "Detection", TDS3_IC_POLICE);
    tds3_w_row(card, "signature",
               hit.cat == 0xFF ? "your watch list" : tds3_sent_cat_label(hit.cat),
               tds3_col(TH->text));

    tds3_w_row(card, "confidence",
               hit.conf == TDS3_SENT_CONF_HIGH ? "high" : "low",
               tds3_col(hit.conf == TDS3_SENT_CONF_HIGH ? TH->bad : TH->caution));
    tds3_w_row(card, "evidence", hit.evidence[0] ? hit.evidence : "-",
               tds3_col(TH->text));
    mac_str(v, sizeof(v), hit.mac, 6);
    tds3_w_row(card, "address", v, tds3_col(TH->text));
    tds3_w_row(card, "radio", hit.is_ble ? "BLE" : "Wi-Fi", tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d dBm", (int)hit.rssi);
    tds3_w_row(card, "strongest", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)hit.seen);
    tds3_w_row(card, "sightings", v, tds3_col(TH->text));

    const unsigned s = hit.uptime_s, hh = s / 3600, mm = (s % 3600) / 60;
    snprintf(v, sizeof(v), "%uh %02um into this session", hh, mm);
    tds3_w_row(card, "first seen", v, tds3_col(TH->text));

    if (hit.conf == TDS3_SENT_CONF_LOW) {
        muted(body, "Matched on a broadcast name. Names are free text - worth a "
                    "look, not an identification.");
    } else if (hit.cat != 0xFF) {
        muted(body, "Matched on the manufacturer its address resolves to. A "
                    "device does not choose its OUI, so this is the stronger "
                    "of the two signals.");
    }
}

static void hits_clear(lv_event_t *e)
{
    (void)e;
    tds3_sentinel_hits_clear();
    lv_async_call(guard_rebuild_async, NULL);
}

static void hits_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Flagged");
    const int n = tds3_sentinel_hit_count();

    if (!n) {
        muted(c, "Nothing has matched this session.");
        muted(c, "Flagged hits live in memory only for now - they are lost on a "
                 "restart. The durable log needs the SD shield.");
        return;
    }

    char sub[56];
    for (int i = n - 1; i >= 0; i--) {
        const tds3_hit_t *h = tds3_sentinel_hit_at(i);
        snprintf(sub, sizeof(sub), "%s  %s conf  %d dBm",
                 h->cat == 0xFF ? "watch list" : tds3_sent_cat_label(h->cat),
                 h->conf == TDS3_SENT_CONF_HIGH ? "high" : "low",
                 (int)h->rssi);
        tds3_w_tile(c, h->cat == 0xFF ? TDS3_IC_WATCH : TDS3_IC_POLICE,
                    h->name, sub, hit_detail, (void *)(intptr_t)i);
    }

    tds3_w_button(c, "Clear detections", tds3_col(TH->panel_alt), hits_clear, NULL);
    muted(c, "Kept in memory only. The durable log needs the SD shield.");
}

static void sig_toggled(lv_event_t *e)
{
    lv_obj_t *cb = lv_event_get_target(e);
    const int c = (int)(intptr_t)lv_event_get_user_data(e);
    uint16_t m = tds3_sentinel_mask();

    if (lv_obj_has_state(cb, LV_STATE_CHECKED)) {
        m |= (uint16_t)(1u << c);
    } else {
        m &= (uint16_t)~(1u << c);
    }
    tds3_sentinel_set_mask(m);
}

static void sigs_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Signatures");
    const uint16_t m = tds3_sentinel_mask();

    muted(c, "Which signatures raise a detection. A name alone is a lead, "
             "not proof.");

    for (int i = 0; i < TDS3_SENT_COUNT; i++) {
        lv_obj_t *cb = lv_checkbox_create(c);
        lv_checkbox_set_text(cb, tds3_sent_cat_label(i));
        lv_obj_set_style_text_color(cb, tds3_col(TH->text), 0);
        lv_obj_set_style_bg_color(cb, tds3_col(TH->panel_alt), LV_PART_INDICATOR);
        lv_obj_set_style_border_color(cb, tds3_col(TH->border), LV_PART_INDICATOR);
        lv_obj_set_style_border_width(cb, 2, LV_PART_INDICATOR);
        lv_obj_set_style_bg_color(cb, tds3_col(TH->accent),
                                  LV_PART_INDICATOR | LV_STATE_CHECKED);
        lv_obj_set_style_pad_all(cb, 6, LV_PART_INDICATOR);
        if (m & (1u << i)) {
            lv_obj_add_state(cb, LV_STATE_CHECKED);
        }
        lv_obj_add_event_cb(cb, sig_toggled, LV_EVENT_VALUE_CHANGED,
                            (void *)(intptr_t)i);
    }
}

static lv_obj_t *s_mac_ta;
static lv_obj_t *s_scope_sw;

static void watch_gone(lv_event_t *e)
{
    (void)e;
    s_mac_ta = NULL;
    s_scope_sw = NULL;
    tds3_ui_fab_show(true);
}

static int parse_mac(const char *s, uint8_t out[6])
{
    int n = 0;
    uint8_t cur = 0;
    int half = 0;
    for (; *s && n < 6; s++) {
        int v;
        if (*s >= '0' && *s <= '9') {
            v = *s - '0';
        } else if (*s >= 'a' && *s <= 'f') {
            v = *s - 'a' + 10;
        } else if (*s >= 'A' && *s <= 'F') {
            v = *s - 'A' + 10;
        } else {
            continue;
        }
        cur = (uint8_t)((cur << 4) | v);
        if (++half == 2) {
            out[n++] = cur;
            cur = 0;
            half = 0;
        }
    }

    return half ? -1 : n;
}

static void watch_save(lv_event_t *e)
{
    (void)e;
    if (!s_mac_ta) {
        return;
    }
    uint8_t mac[6] = {0};
    const int n = parse_mac(lv_textarea_get_text(s_mac_ta), mac);

    if (n < 3) {
        tds3_ui_set_status(n < 0 ? "Incomplete octet"
                                 : "Need at least 3 bytes (an OUI)");
        return;
    }

    const bool whole_vendor = s_scope_sw && lv_obj_has_state(s_scope_sw, LV_STATE_CHECKED);
    const uint8_t pref = (whole_vendor || n < 6) ? 3 : 6;

    if (tds3_sentinel_watch_add(mac, pref, "flagged") != ESP_OK) {
        tds3_ui_set_status("Watch list is full");
        return;
    }
    tds3_ui_set_status(pref >= 6 ? "Device flagged" : "Vendor flagged");
    tds3_nav_back();
}

static void watch_add_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Flag a device");
    lv_obj_add_event_cb(lv_obj_get_parent(c), watch_gone, LV_EVENT_DELETE, NULL);

    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_pad_bottom(c, 8, 0);
    tds3_ui_fab_show(false);

    s_mac_ta = lv_textarea_create(c);
    lv_obj_set_width(s_mac_ta, lv_pct(100));
    lv_obj_set_height(s_mac_ta, 38);
    lv_textarea_set_one_line(s_mac_ta, true);
    lv_textarea_set_max_length(s_mac_ta, 17);
    lv_textarea_set_placeholder_text(s_mac_ta, "aa:bb:cc:dd:ee:ff");
    lv_obj_set_style_bg_color(s_mac_ta, tds3_col(TH->panel), 0);
    lv_obj_set_style_text_color(s_mac_ta, tds3_col(TH->text), 0);
    lv_obj_set_style_border_color(s_mac_ta, tds3_col(TH->border), 0);

    lv_obj_t *row = lv_obj_create(c);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *lab = lv_label_create(row);
    lv_label_set_text(lab, "Whole vendor");
    lv_obj_set_style_text_color(lab, tds3_col(TH->text), 0);
    lv_obj_align(lab, LV_ALIGN_LEFT_MID, 0, 0);

    s_scope_sw = lv_switch_create(row);
    lv_obj_set_size(s_scope_sw, 46, 26);
    lv_obj_align(s_scope_sw, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_obj_set_style_bg_color(s_scope_sw, tds3_col(TH->border), LV_PART_MAIN);
    lv_obj_set_style_bg_color(s_scope_sw, tds3_col(TH->accent),
                              LV_PART_INDICATOR | LV_STATE_CHECKED);

    tds3_w_button(c, "Flag it", tds3_col(TH->accent), watch_save, NULL);

    static const char *const KEYS[] = {
        "1", "2", "3", "A", "B", "\n",
        "4", "5", "6", "C", "D", "\n",
        "7", "8", "9", "E", "F", "\n",
        ":", "0", LV_SYMBOL_BACKSPACE, "",
    };
    static const lv_buttonmatrix_ctrl_t CTRL[] = {
        4, 4, 4, 4, 4,
        4, 4, 4, 4, 4,
        4, 4, 4, 4, 4,
        4, 4, 6,
    };
    lv_obj_t *kb = lv_keyboard_create(c);
    lv_obj_set_width(kb, lv_pct(100));
    lv_obj_set_height(kb, 140);
    lv_keyboard_set_mode(kb, LV_KEYBOARD_MODE_USER_1);
    lv_keyboard_set_map(kb, LV_KEYBOARD_MODE_USER_1, KEYS, CTRL);
    lv_keyboard_set_textarea(kb, s_mac_ta);
}

static void watch_drop(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    tds3_sentinel_watch_remove(i);
    tds3_nav_back();
}

static void watch_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    const tds3_watch_t *w = tds3_sentinel_watch_at(i);
    if (!w) {
        return;
    }
    char v[32];
    mac_str(v, sizeof(v), w->mac, w->pref_len);

    lv_obj_t *body = tds3_popup_open(w->name);
    lv_obj_t *card = tds3_w_card(body, "Your flag", TDS3_IC_WATCH);
    tds3_w_row(card, "address", v, tds3_col(TH->text));
    tds3_w_row(card, "scope", w->pref_len >= 6 ? "this device" : "whole vendor",
               tds3_col(TH->text));
    tds3_w_button(body, "Remove", tds3_col(TH->bad), watch_drop,
                  (void *)(intptr_t)i);
}

static void watch_open(lv_event_t *e)
{
    (void)e;
    lv_obj_t *c = tds3_nav_open("Watch list");
    const int n = tds3_sentinel_watch_count();

    tds3_w_tile(c, TDS3_IC_WATCH, "Flag a device", "by MAC, or a whole vendor",
                watch_add_open, NULL);

    if (!n) {
        muted(c, "Nothing flagged yet. Anything you add here is checked on "
                 "every scan, whatever the signature settings say.");
        return;
    }

    char v[32];
    for (int i = 0; i < n; i++) {
        const tds3_watch_t *w = tds3_sentinel_watch_at(i);
        mac_str(v, sizeof(v), w->mac, w->pref_len);
        tds3_w_tile(c, TDS3_IC_WATCH, w->name, v, watch_detail,
                    (void *)(intptr_t)i);
    }
}

static void armed_toggled(lv_event_t *e)
{
    lv_obj_t *sw = lv_event_get_target(e);
    tds3_sentinel_set_armed(lv_obj_has_state(sw, LV_STATE_CHECKED));
    lv_async_call(guard_rebuild_async, NULL);
}

static void guard_rebuild_async(void *unused)
{
    (void)unused;

    tds3_nav_back();
    tds3_guard_open();
}

void tds3_guard_open(void)
{
    lv_obj_t *c = tds3_nav_open("Guard Dog");
    tds3_sentinel_mark_read();

    const bool armed = tds3_sentinel_armed();
    const int hits = tds3_sentinel_hit_count();
    char v[40];

    lv_obj_t *card = tds3_w_card(c, "Watching", TDS3_IC_POLICE);

    lv_obj_t *row = lv_obj_create(card);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, 30);
    lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(row, 0, 0);
    lv_obj_set_style_pad_all(row, 0, 0);
    lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *lab = lv_label_create(row);
    lv_label_set_text(lab, armed ? "Armed" : "Disarmed");
    lv_obj_set_style_text_color(lab, tds3_col(armed ? TH->good : TH->muted), 0);

    tds3_w_fit(lab, TDS3_ROW_W - 50 - 6);
    lv_obj_align(lab, LV_ALIGN_LEFT_MID, 0, 0);

    lv_obj_t *sw = lv_switch_create(row);
    lv_obj_set_size(sw, 50, 28);
    lv_obj_align(sw, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_obj_set_style_bg_color(sw, tds3_col(TH->border), LV_PART_MAIN);
    lv_obj_set_style_bg_color(sw, tds3_col(TH->accent),
                              LV_PART_INDICATOR | LV_STATE_CHECKED);
    if (armed) {
        lv_obj_add_state(sw, LV_STATE_CHECKED);
    }
    lv_obj_add_event_cb(sw, armed_toggled, LV_EVENT_VALUE_CHANGED, NULL);

    snprintf(v, sizeof(v), "%d of %d", __builtin_popcount(tds3_sentinel_mask()),
             TDS3_SENT_COUNT);
    tds3_w_row(card, "signatures on", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%d", tds3_sentinel_watch_count());
    tds3_w_row(card, "devices you flagged", v, tds3_col(TH->text));

    muted(card, armed
                ? "Every scan is checked and detections are called out."
                : "Still checking every scan and keeping the list - it just "
                  "will not interrupt you. Arm it to be told.");

    snprintf(v, sizeof(v), "%d this session", hits);
    tds3_w_tile(c, TDS3_IC_ALERT, "Flagged", v, hits_open, NULL);
    snprintf(v, sizeof(v), "%d of %d on", __builtin_popcount(tds3_sentinel_mask()),
             TDS3_SENT_COUNT);
    tds3_w_tile(c, TDS3_IC_GEAR, "Signatures", v, sigs_open, NULL);
    snprintf(v, sizeof(v), "%d flagged", tds3_sentinel_watch_count());
    tds3_w_tile(c, TDS3_IC_WATCH, "Watch list", v, watch_open, NULL);

    muted(c, "Matches a broadcast name or a vendor. Checked on every scan.");
}
