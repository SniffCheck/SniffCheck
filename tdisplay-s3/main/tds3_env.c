#include "tds3_env.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"

#include "cluster_proto.h"
#include "tds3_link.h"
#include "sv_env.h"
#include "sv_radio.h"
#include "tds3_keypad.h"
#include "tds3_nav.h"
#include "tds3_popup.h"
#include "tds3_theme.h"
#include "tds3_ui.h"
#include "tds3_widgets.h"

static const char *TAG = "tds3_env";

#define TH tds3_theme()

static node_env_rsp_t s_list;
static node_env_rsp_t s_marks;
static node_env_rsp_t s_run;

static int s_open_env = -1;
static int s_mark_page;

static void note(lv_obj_t *parent, const char *text)
{
    lv_obj_t *l = tds3_w_label(parent);
    lv_obj_set_style_text_color(l, tds3_col(TH->muted), 0);
    lv_label_set_text(l, text);
}

static esp_err_t env_ask(uint8_t op, int8_t idx, uint8_t arg, uint8_t flags,
                         uint64_t unit, const char *text, node_env_rsp_t *out)
{
    node_env_req_t r = {0};
    r.op = op;
    r.idx = idx;
    r.arg = arg;
    r.flags = flags;
    r.unit = unit;
    if (text) {
        snprintf(r.text, sizeof(r.text), "%s", text);
    }
    const esp_err_t err = tds3_link_env(&r, out);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "env op %u: %s", (unsigned)op, esp_err_to_name(err));
    }
    return err;
}

static bool env_extra(int idx, sv_env_entry_t *out)
{
    sv_radio_env_lock();
    const bool ok = sv_env_get(idx, out);
    sv_radio_env_unlock();
    return ok;
}

static bool refresh_list(void)
{
    return env_ask(NODE_ENV_GET_LIST, -1, 0, 0, 0, NULL, &s_list) == ESP_OK;
}

bool tds3_env_run_active(void)
{
    if (env_ask(NODE_ENV_GET_RUN, -1, 0, 0, 0, NULL, &s_run) != ESP_OK) {
        return false;
    }
    return s_run.run_active != 0;
}

int tds3_env_run_done(void) { return s_run.run_done; }
int tds3_env_run_want(void) { return s_run.run_want; }

static lv_obj_t *s_name_ta;
static int8_t    s_name_target;

static void name_gone(lv_event_t *e)
{
    (void)e;
    s_name_ta = NULL;
    tds3_ui_fab_show(true);
}

static void name_save(lv_event_t *e)
{
    (void)e;
    if (!s_name_ta) {
        return;
    }
    const char *txt = lv_textarea_get_text(s_name_ta);

    if (txt && txt[0]) {
        env_ask(NODE_ENV_LABEL, s_name_target, 0, 0, 0, txt, NULL);
    }
    tds3_nav_back();
}

static void name_page(int8_t target, const char *current, const char *title)
{
    s_name_target = target;

    lv_obj_t *c = tds3_nav_open(title);
    lv_obj_add_event_cb(lv_obj_get_parent(c), name_gone, LV_EVENT_DELETE, NULL);

    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_pad_bottom(c, 8, 0);
    tds3_ui_fab_show(false);

    s_name_ta = lv_textarea_create(c);
    lv_obj_set_width(s_name_ta, lv_pct(100));
    lv_obj_set_height(s_name_ta, 40);
    lv_textarea_set_one_line(s_name_ta, true);
    lv_textarea_set_max_length(s_name_ta, NODE_ENV_LABEL_MAX - 1);
    lv_textarea_set_placeholder_text(s_name_ta, "Home, Work, the cafe");
    if (current && current[0]) {
        lv_textarea_set_text(s_name_ta, current);
    }
    lv_obj_set_style_bg_color(s_name_ta, tds3_col(TH->panel), 0);
    lv_obj_set_style_text_color(s_name_ta, tds3_col(TH->text), 0);
    lv_obj_set_style_border_color(s_name_ta, tds3_col(TH->border), 0);

    tds3_w_button(c, "Save", tds3_col(TH->accent), name_save, NULL);

    tds3_keypad_create(c, s_name_ta);
}

static void rename_clicked(lv_event_t *e)
{
    (void)e;
    const node_env_entry_t *en = NULL;
    for (int i = 0; i < s_list.count; i++) {
        if (s_list.u.entries[i].idx == (uint8_t)s_open_env) {
            en = &s_list.u.entries[i];
            break;
        }
    }
    name_page((int8_t)s_open_env, en ? en->label : NULL, "Name it");
}

static void marks_open(void);

static void marks_reopen(void)
{
    marks_open();
}

static void mark_pin(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= s_marks.count) {
        return;
    }
    const node_env_mark_t *m = &s_marks.u.marks[i];
    const bool pinned = (m->flags & 0x01u) != 0;
    env_ask(NODE_ENV_PIN, (int8_t)s_open_env, pinned ? 0 : 1, 0, m->unit,
            NULL, NULL);
    tds3_nav_reopen(marks_reopen);
}

static void mark_drop(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= s_marks.count) {
        return;
    }
    env_ask(NODE_ENV_DROP, (int8_t)s_open_env, 0, 0, s_marks.u.marks[i].unit,
            NULL, NULL);
    tds3_nav_reopen(marks_reopen);
}

static void mark_detail(lv_event_t *e)
{
    const int i = (int)(intptr_t)lv_event_get_user_data(e);
    if (i < 0 || i >= s_marks.count) {
        return;
    }
    const node_env_mark_t m = s_marks.u.marks[i];

    char title[28];
    snprintf(title, sizeof(title), "%s", m.name[0] ? m.name : "landmark");
    lv_obj_t *body = tds3_popup_open(title);

    char v[32];
    lv_obj_t *card = tds3_w_card(body, "Landmark", TDS3_IC_ROUTER);
    snprintf(v, sizeof(v), "%u", (unsigned)m.hits);
    tds3_w_row(card, "times heard", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u", (unsigned)m.scans_seen);
    tds3_w_row(card, "scans seen in", v, tds3_col(TH->text));
    tds3_w_row(card, "fixture", (m.flags & 0x02u) ? "confirmed" : "not yet",
               tds3_col((m.flags & 0x02u) ? TH->good : TH->muted));
    tds3_w_row(card, "pinned", (m.flags & 0x01u) ? "yes" : "no",
               tds3_col(TH->text));

    snprintf(v, sizeof(v), "%08X%08X",
             (unsigned)(m.unit >> 32), (unsigned)(m.unit & 0xFFFFFFFFu));
    tds3_popup_kv(card, "unit", v);

    note(card, (m.flags & 0x02u)
         ? "Confirmed fixtures are what a match is decided on. Pin one you know "
           "is furniture; drop one you know was passing through."
         : "Seen too few times to count towards a match yet.");

    tds3_w_button(body, (m.flags & 0x01u) ? "Unpin" : "Pin as furniture",
                  tds3_col(TH->accent), mark_pin, (void *)(intptr_t)i);
    tds3_w_button(body, "Forget this landmark", tds3_col(TH->bad), mark_drop,
                  (void *)(intptr_t)i);
}

static void mark_page_next(lv_event_t *e)
{
    (void)e;
    s_mark_page++;
    tds3_nav_reopen(marks_reopen);
}

static void mark_page_prev(lv_event_t *e)
{
    (void)e;
    if (s_mark_page > 0) {
        s_mark_page--;
    }
    tds3_nav_reopen(marks_reopen);
}

static void marks_open(void)
{
    lv_obj_t *c = tds3_nav_open("Landmarks");

    if (env_ask(NODE_ENV_GET_MARKS, (int8_t)s_open_env, (uint8_t)s_mark_page,
                0, 0, NULL, &s_marks) != ESP_OK) {
        note(c, "No node - the environment model lives on it.");
        return;
    }

    char v[64];
    const int first = s_mark_page * NODE_ENV_PAGE;
    snprintf(v, sizeof(v), "%d-%d of %u", first + 1,
             first + s_marks.count, (unsigned)s_marks.total);
    lv_obj_t *card = tds3_w_card(c, "Landmarks", TDS3_IC_HOME);
    tds3_w_row(card, "showing", v, tds3_col(TH->text));
    note(card, "Each one is a fixed access point, not a BSSID - a router "
               "with three radios is one landmark. Phones, hotspots, cars and "
               "anything else that moves are never used. The anchor is the "
               "most reliably present, strongest AP here.");

    for (int i = 0; i < s_marks.count; i++) {
        const node_env_mark_t *m = &s_marks.u.marks[i];
        char title[28], sub[56];
        snprintf(title, sizeof(title), "%s",
                 m->name[0] ? m->name : "(no name)");
        snprintf(sub, sizeof(sub), "%u scans%s%s%s", (unsigned)m->hits,
                 (m->flags & SV_LM_ANCHOR) ? "  ANCHOR" : "",
                 (m->flags & 0x02u) ? "  fixture" : "",
                 (m->flags & 0x01u) ? "  pinned" : "");
        tds3_w_tile(c, TDS3_IC_ROUTER, title, sub, mark_detail,
                    (void *)(intptr_t)i);
    }

    if (!s_marks.count) {
        note(c, "Nothing here yet. Landmarks appear as scans are folded in.");
    }
    if (s_mark_page > 0) {
        tds3_w_button(c, "Previous", tds3_col(TH->panel_alt), mark_page_prev,
                      NULL);
    }
    if (first + s_marks.count < s_marks.total) {
        tds3_w_button(c, "More", tds3_col(TH->panel_alt), mark_page_next, NULL);
    }
}

static void marks_clicked(lv_event_t *e)
{
    (void)e;
    s_mark_page = 0;
    marks_open();
}

static void env_detail_open(void);

static void env_forget(lv_event_t *e)
{
    (void)e;
    env_ask(NODE_ENV_FORGET, (int8_t)s_open_env, 0, 0, 0, NULL, NULL);
    tds3_ui_set_status("Environment forgotten");
    tds3_nav_back();
}

static void env_detail_open(void)
{
    const node_env_entry_t *en = NULL;
    for (int i = 0; i < s_list.count; i++) {
        if (s_list.u.entries[i].idx == (uint8_t)s_open_env) {
            en = &s_list.u.entries[i];
            break;
        }
    }
    if (!en) {
        return;
    }
    const node_env_entry_t e = *en;

    sv_env_entry_t x;
    const bool have_x = env_extra(e.idx, &x);

    char title[NODE_ENV_LABEL_MAX + 12];
    snprintf(title, sizeof(title), "%s",
             e.label[0] ? e.label : have_x ? x.id : "Unnamed place");
    lv_obj_t *c = tds3_nav_open(title);

    char v[32];
    lv_obj_t *card = tds3_w_card(c, "This place", TDS3_IC_HOME);

    if (have_x) {
        tds3_w_row(card, "ID", x.id, tds3_col(TH->accent));
        tds3_w_row(card, "anchor AP", x.anchor[0] ? x.anchor : "-",
                   tds3_col(TH->text));
        if (x.has_gps) {
            snprintf(v, sizeof(v), "%.4f,%.4f", x.lat_e7 / 1e7, x.lon_e7 / 1e7);
            tds3_w_row(card, "GPS", v, tds3_col(TH->text));
        } else {
            tds3_w_row(card, "GPS", "not fitted yet", tds3_col(TH->muted));
        }
    }

    snprintf(v, sizeof(v), "%u", (unsigned)e.scans);
    tds3_w_row(card, "scans here", v, tds3_col(TH->accent));
    snprintf(v, sizeof(v), "%u", (unsigned)e.landmarks);
    tds3_w_row(card, "landmarks", v, tds3_col(TH->text));
    snprintf(v, sizeof(v), "%u%%", (unsigned)e.quality);
    tds3_w_row(card, "confidence", v,
               tds3_col(e.quality >= 60 ? TH->good
                      : e.quality >= 30 ? TH->caution : TH->muted));
    tds3_w_row(card, "recognised", (e.flags & NODE_ENV_E_KNOWN) ? "yes" : "not yet",
               tds3_col((e.flags & NODE_ENV_E_KNOWN) ? TH->good : TH->muted));
    if (e.flags & NODE_ENV_E_CURRENT) {
        tds3_w_row(card, "right now", "you are here", tds3_col(TH->good));
        snprintf(v, sizeof(v), "%u%%", (unsigned)s_list.similarity);
        tds3_w_row(card, "match", v, tds3_col(TH->text));
    }

    note(card, (e.flags & NODE_ENV_E_KNOWN)
         ? "Seen often enough, with enough confirmed fixtures, to be trusted as "
           "a place rather than a coincidence."
         : "Not enough scans or fixtures yet to be recognised on arrival. It "
           "keeps building every time you are here.");

    tds3_w_button(c, e.label[0] ? "Rename" : "Name it", tds3_col(TH->accent),
                  rename_clicked, NULL);

    snprintf(v, sizeof(v), "%u to edit", (unsigned)e.landmarks);
    tds3_w_tile(c, TDS3_IC_ROUTER, "Landmarks", v, marks_clicked, NULL);
    note(c, "Pin what you know is fixed and drop what was passing through. A "
            "car that was parked outside for two enrolment scans otherwise "
            "counts as part of the room.");

    tds3_w_button(c, "Forget this place", tds3_col(TH->bad), env_forget, NULL);
}

static void env_clicked(lv_event_t *e)
{
    s_open_env = (int)(intptr_t)lv_event_get_user_data(e);
    env_detail_open();
}

void tds3_env_known_open(void)
{
    lv_obj_t *c = tds3_nav_open("Known");

    if (!refresh_list()) {
        note(c, "No node attached. The place model lives on it, so there is "
                "nothing to read - not nothing to show.");
        return;
    }

    if (!s_list.count) {
        note(c, "No environments yet. One builds itself wherever you scan for "
                "long enough, or you can enrol one deliberately under New.");
        return;
    }

    char sub[64];
    for (int i = 0; i < s_list.count; i++) {
        const node_env_entry_t *e = &s_list.u.entries[i];
        snprintf(sub, sizeof(sub), "%u scans  %u landmarks%s",
                 (unsigned)e->scans, (unsigned)e->landmarks,
                 (e->flags & NODE_ENV_E_CURRENT) ? "  - here now" : "");
        sv_env_entry_t x;
        const bool have_x = env_extra(e->idx, &x);
        char ttl[40];
        if (have_x && e->label[0]) {
            snprintf(ttl, sizeof(ttl), "%s", e->label);
            snprintf(sub, sizeof(sub), "%s  %u scans%s", x.id, (unsigned)e->scans,
                     (e->flags & NODE_ENV_E_CURRENT) ? "  here now" : "");
        } else {
            snprintf(ttl, sizeof(ttl), "%s", have_x ? x.id : "Unnamed place");
        }
        tds3_w_tile(c,
                    (e->flags & NODE_ENV_E_CURRENT) ? TDS3_IC_HOME : TDS3_IC_ROUTER,
                    ttl, sub, env_clicked, (void *)(intptr_t)e->idx);
    }

    if (s_list.cur < 0) {
        note(c, "Nowhere recognised right now. That is a real answer - most "
                "places are not anywhere you have been.");
    }
}

static bool     s_new_moving = true;
static uint8_t  s_new_scans = 5;
static uint8_t  s_new_gap_s = 15;
static bool     s_new_fresh = true;

static const uint8_t k_scan_counts[] = { 3, 5, 8, 12 };
static const uint8_t k_gaps[] = { 5, 10, 15, 30 };

static void new_reopen(void)
{
    tds3_env_new_open();
}

static void pick_moving(lv_event_t *e)
{
    s_new_moving = (bool)(intptr_t)lv_event_get_user_data(e);
    tds3_nav_reopen(new_reopen);
}

static void pick_count(lv_event_t *e)
{
    s_new_scans = (uint8_t)(intptr_t)lv_event_get_user_data(e);
    tds3_nav_reopen(new_reopen);
}

static void pick_gap(lv_event_t *e)
{
    s_new_gap_s = (uint8_t)(intptr_t)lv_event_get_user_data(e);
    tds3_nav_reopen(new_reopen);
}

static void pick_fresh(lv_event_t *e)
{
    lv_obj_t *sw = lv_event_get_target(e);
    s_new_fresh = lv_obj_has_state(sw, LV_STATE_CHECKED);
}

static lv_obj_t   *s_run_body;
static lv_timer_t *s_run_tick;

static bool s_run_seen;
static bool s_run_state;

static void run_poll(void)
{
    s_run_state = tds3_env_run_active();
    if (s_run_state) {
        s_run_seen = true;
    }
}

static void run_render(void)
{
    if (!s_run_body) {
        return;
    }
    const bool active = s_run_state;

    char buf[160];
    if (active) {
        snprintf(buf, sizeof(buf),
                 "Scan %d of %d.\n\n%s",
                 tds3_env_run_done() + 1, tds3_env_run_want(),
                 s_new_moving
                     ? "Move somewhere else in the same place between scans."
                     : "Stay where you are.");
    } else {
        snprintf(buf, sizeof(buf),
                 "Done. %d scans folded in.\n\nName it so it is recognisable "
                 "the next time you walk in.", tds3_env_run_want());
    }
    lv_label_set_text(s_run_body, buf);
}

static void run_tick(lv_timer_t *t)
{
    (void)t;

    run_poll();
    run_render();
    if (s_run_seen && !s_run_state) {

        lv_timer_delete(s_run_tick);
        s_run_tick = NULL;
        name_page(-1, NULL, "Name this place");
    }
}

static void run_gone(lv_event_t *e)
{
    (void)e;
    if (s_run_tick) {
        lv_timer_delete(s_run_tick);
        s_run_tick = NULL;
    }
    s_run_body = NULL;
}

static void run_cancel(lv_event_t *e)
{
    (void)e;
    env_ask(NODE_ENV_CANCEL, -1, 0, 0, 0, NULL, NULL);
    tds3_ui_set_status("Learning cancelled");
    tds3_nav_back();
}

static void run_start(lv_event_t *e)
{
    (void)e;
    const uint8_t flags = (uint8_t)((s_new_moving ? NODE_ENV_F_REPOSITION : 0) |
                                    (s_new_fresh ? NODE_ENV_F_FRESH : 0));
    if (env_ask(NODE_ENV_LEARN, -1, s_new_scans, flags, 0, NULL, NULL) != ESP_OK) {
        tds3_ui_set_status("No node - cannot learn");
        return;
    }

    tds3_scan_set(true);

    lv_obj_t *c = tds3_nav_open("Learning");
    lv_obj_add_event_cb(lv_obj_get_parent(c), run_gone, LV_EVENT_DELETE, NULL);

    s_run_body = tds3_w_card_text(c, "Enrolling", TDS3_IC_HOME);
    s_run_seen = false;
    s_run_state = true;
    run_render();

    char adv[120];
    snprintf(adv, sizeof(adv),
             s_new_moving
                 ? "Move every %u seconds or so. A landmark seen from several "
                   "spots is a fixture; one seen from a single spot is dropped "
                   "at the end."
                 : "Standing still cannot tell a fixture from a passer-by, so "
                   "everything heard is kept and the confidence is reported "
                   "lower. (%u second cadence.)",
             (unsigned)s_new_gap_s);
    note(c, adv);

    tds3_w_button(c, "Cancel", tds3_col(TH->bad), run_cancel, NULL);

    s_run_tick = lv_timer_create(run_tick, 1000, NULL);
}

void tds3_env_new_open(void)
{
    lv_obj_t *c = tds3_nav_open("New");
    char v[32];

    lv_obj_t *how = tds3_w_card(c, "How you will scan", TDS3_IC_MODE);
    tds3_w_button(how, s_new_moving ? "Moving (chosen)" : "Moving",
                  tds3_col(s_new_moving ? TH->accent : TH->panel_alt),
                  pick_moving, (void *)(intptr_t)1);
    tds3_w_button(how, s_new_moving ? "Stationary" : "Stationary (chosen)",
                  tds3_col(s_new_moving ? TH->panel_alt : TH->accent),
                  pick_moving, (void *)(intptr_t)0);
    note(how, s_new_moving
         ? "You walk around the place between scans. Landmarks that show from "
           "several positions are kept as fixtures; the rest are dropped at the "
           "end. This is what earns full confidence."
         : "You stay put. Everything heard is kept, because standing still "
           "cannot tell a fixture from someone walking past - and the "
           "confidence is reported lower rather than pretended.");

    lv_obj_t *nc = tds3_w_card(c, "How many scans", TDS3_IC_ROTATE);
    snprintf(v, sizeof(v), "%u", (unsigned)s_new_scans);
    tds3_w_row(nc, "scans", v, tds3_col(TH->accent));
    for (size_t i = 0; i < sizeof(k_scan_counts) / sizeof(k_scan_counts[0]); i++) {
        snprintf(v, sizeof(v), "%u scans", (unsigned)k_scan_counts[i]);
        tds3_w_button(nc, v,
                      tds3_col(k_scan_counts[i] == s_new_scans ? TH->accent
                                                               : TH->panel_alt),
                      pick_count, (void *)(intptr_t)k_scan_counts[i]);
    }

    lv_obj_t *gc = tds3_w_card(c, "How far apart", TDS3_IC_SIGNAL);
    snprintf(v, sizeof(v), "%u s", (unsigned)s_new_gap_s);
    tds3_w_row(gc, "interval", v, tds3_col(TH->accent));
    for (size_t i = 0; i < sizeof(k_gaps) / sizeof(k_gaps[0]); i++) {
        snprintf(v, sizeof(v), "%u s", (unsigned)k_gaps[i]);
        tds3_w_button(gc, v,
                      tds3_col(k_gaps[i] == s_new_gap_s ? TH->accent
                                                        : TH->panel_alt),
                      pick_gap, (void *)(intptr_t)k_gaps[i]);
    }

    lv_obj_t *fc = tds3_w_card(c, "Start a new one", TDS3_IC_HOME);
    lv_obj_t *frow = lv_obj_create(fc);
    lv_obj_set_width(frow, lv_pct(100));
    lv_obj_set_height(frow, 30);
    lv_obj_set_style_bg_opa(frow, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(frow, 0, 0);
    lv_obj_set_style_pad_all(frow, 0, 0);
    lv_obj_remove_flag(frow, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *fl = lv_label_create(frow);
    lv_label_set_text(fl, "Fresh place");
    lv_obj_set_style_text_color(fl, tds3_col(TH->text), 0);
    tds3_w_fit(fl, TDS3_ROW_W - 56);
    lv_obj_align(fl, LV_ALIGN_LEFT_MID, 0, 0);

    lv_obj_t *fsw = lv_switch_create(frow);
    lv_obj_set_size(fsw, 50, 28);
    lv_obj_align(fsw, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_obj_set_style_bg_color(fsw, tds3_col(TH->border), LV_PART_MAIN);
    lv_obj_set_style_bg_color(fsw, tds3_col(TH->accent),
                              LV_PART_INDICATOR | LV_STATE_CHECKED);
    if (s_new_fresh) {
        lv_obj_add_state(fsw, LV_STATE_CHECKED);
    }
    lv_obj_add_event_cb(fsw, pick_fresh, LV_EVENT_VALUE_CHANGED, NULL);
    note(fc, "On, this starts a place of its own. Off, it adds what it hears "
             "to whichever environment you are already in - which is what you "
             "want for a room you enrolled from the doorway and are now "
             "standing in the middle of.");

    tds3_w_button(c, "Start learning", tds3_col(TH->good), run_start, NULL);
}

static void go_known(lv_event_t *e) { (void)e; tds3_env_known_open(); }
static void go_new(lv_event_t *e)   { (void)e; tds3_env_new_open(); }

void tds3_env_open(void)
{
    lv_obj_t *c = tds3_nav_open("Environment");

    char sub[64];
    const bool have = refresh_list();

    if (have && s_list.cur >= 0) {
        const node_env_entry_t *cur = NULL;
        for (int i = 0; i < s_list.count; i++) {
            if (s_list.u.entries[i].flags & NODE_ENV_E_CURRENT) {
                cur = &s_list.u.entries[i];
                break;
            }
        }
        lv_obj_t *card = tds3_w_card(c, "Where you are", TDS3_IC_HOME);
        tds3_w_row(card, "place",
                   (cur && cur->label[0]) ? cur->label : "unnamed",
                   tds3_col(TH->accent));
        snprintf(sub, sizeof(sub), "%u%%", (unsigned)s_list.similarity);
        tds3_w_row(card, "match", sub, tds3_col(TH->text));
    } else if (have) {
        lv_obj_t *card = tds3_w_card(c, "Where you are", TDS3_IC_HOME);
        note(card, "Nowhere recognised. Most places are not somewhere you have "
                   "been, and saying so is the answer rather than a failure.");
    }

    snprintf(sub, sizeof(sub), have ? "%u remembered" : "needs the node",
             (unsigned)(have ? s_list.total : 0));
    tds3_w_tile(c, TDS3_IC_HOME, "Known", sub, go_known, NULL);
    tds3_w_tile(c, TDS3_IC_SCAN, "New", "enrol somewhere deliberately",
                go_new, NULL);

    note(c, "Places build themselves from ordinary scanning. Enrolling one is "
            "for when you want it recognised properly the first time.");
}
