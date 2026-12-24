
#include "sc_adv_ui.h"
#include "sc_profile.h"
#include "env_learn.h"
#include "sc_motion.h"
#include "sc_tour.h"
#include "sc_summary.h"
#include "sc_summary_cfg.h"
#include "canary.h"
#include "canary_assoc.h"
#include "canary_sched.h"
#include "canary_keypad.h"
#include "canary_seen.h"
#include "canary_tests.h"
#include "esp_attr.h"
#include "sc_views.h"
#include "display.h"
#include "physical_device_cluster.h"
#include "capture_writer.h"
#include "session_replay.h"
#include "ble_advise.h"
#include "eui_db.h"
#include "sd_store.h"
#include "virtual_pup_walk.h"
#include "sc_privacy.h"
#include "sc_env_cluster.h"
#include "sc_compare.h"

#include "esp_err.h"
#include "esp_log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *TAG = "sc_adv_pages";

extern sc_view_data_t sc_adv_view_data(void);
extern void sc_adv_tour_run_scan(void);
extern void sc_adv_tour_open_basic(void);
extern const char *sc_adv_sleep_label(void);
extern void sc_adv_toggle_sleep(void);
extern const char *sc_adv_tz_label(void);
extern void sc_adv_cycle_tz(void);

extern bool        sc_adv_mode_is_adv(void);
extern const char *sc_adv_mode_label(void);
extern void        sc_adv_toggle_mode(void);
extern const char *sc_adv_boot_scan_label(void);
extern void        sc_adv_toggle_boot_scan(void);
extern const char *sc_adv_tour_boot_label(void);
extern void        sc_adv_toggle_tour_boot(void);
extern const char *sc_adv_auto_ap_label(void);
extern void        sc_adv_toggle_auto_ap(void);
extern void        sc_adv_open_launch_ap(void);
extern void        sc_adv_open_credits(void);

extern esp_err_t   sc_adv_playback_load(const char *id);
extern const char *sc_adv_playback_id(void);
extern void        sc_adv_playback_clear(void);
extern const replay_stats_t *sc_adv_playback_stats(void);
extern esp_err_t sc_adv_compare_run(const char *a, const char *b);

static uint8_t s_open_view;

static void view_page_render(uint8_t page)
{
    const sc_view_t *v = sc_view_get(s_open_view);
    if (!v) return;

    sc_view_data_t d = sc_adv_view_data();

    v->render(&d, page);
}

static uint8_t view_page_count(void)
{
    const sc_view_t *v = sc_view_get(s_open_view);
    if (!v || !v->page_count) return 1;
    sc_view_data_t d = sc_adv_view_data();
    return v->page_count(&d);
}

static sc_page_t page_view = {
    .title         = "RF ENVIRONMENT",
    .render_custom = view_page_render,
    .page_count    = view_page_count,
};

static const char *s_todo_note = "";

static void todo_render(uint8_t page)
{
    (void)page;
    display_draw_string(4, 30, "Not built yet.", UI_THEME_MUTED, UI_THEME_BG, 1);
    display_draw_string(4, 44, s_todo_note,      UI_THEME_MUTED, UI_THEME_BG, 1);
}

static sc_page_t page_todo = {
    .render_custom = todo_render,
};

static const sc_page_t *open_todo(const char *title, const char *note)
{
    page_todo.title = title;
    s_todo_note     = note;
    return &page_todo;
}

extern uint8_t sc_adv_brightness_percent(void);
extern void    sc_adv_cycle_brightness(void);
extern bool    sc_adv_led_enabled(void);
extern void    sc_adv_toggle_led(void);

extern void    sc_adv_set_theme(uint8_t id);

static uint8_t pick_theme_rows(void) { return UI_THEME_COUNT; }
static void pick_theme_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    static const char *const nm[] = { "SniffCheck", "SniffCheck dark", "Midnight blue",
                                      "High contrast", "High contrast dark" };
    (void)colour;
    snprintf(buf, len, "%s %s", (uint8_t)display_theme_get() == idx ? ">" : " ",
             idx < sizeof(nm) / sizeof(nm[0]) ? nm[idx] : "?");
}
static const sc_page_t *pick_theme_tap(uint8_t idx)
{
    sc_adv_set_theme(idx);
    sc_tour_did_it();
    return NULL;
}
static const sc_page_t page_theme_pick = {
    .title     = "THEME",
    .row_count = pick_theme_rows,
    .row_text  = pick_theme_text,
    .on_row    = pick_theme_tap,
};

static uint8_t theme_rows(void) { return UI_THEME_COUNT > 1 ? 3 : 2; }

static void theme_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    switch (idx) {
    case 0:
        snprintf(buf, len, "Brightness      %u%%",
                 (unsigned)sc_adv_brightness_percent());
        break;
    case 1:
        snprintf(buf, len, "Status LED      %s",
                 sc_adv_led_enabled() ? "ON" : "OFF");
        *colour = sc_adv_led_enabled() ? UI_THEME_TITLE : UI_THEME_MUTED;
        break;
    case 2:
        snprintf(buf, len, "Theme      %s", display_theme_name(display_theme_get()));
        break;
    default: break;
    }
}

static const sc_page_t *theme_tap(uint8_t idx)
{
    if (idx == 2) return &page_theme_pick;
    if (idx == 0) sc_adv_cycle_brightness();
    else          sc_adv_toggle_led();
    sc_tour_did_it();
    return NULL;
}

static const sc_page_t page_theme = {
    .title     = "LIGHTS",
    .row_count = theme_rows,
    .row_text  = theme_row_text,
    .on_row    = theme_tap,
};

static uint16_t s_tab_mask = 0xFFFF;

bool sc_adv_tab_enabled(uint8_t view_idx)
{
    return (s_tab_mask >> view_idx) & 1u;
}

static uint8_t tabs_rows(void) { return sc_view_count(); }

static void tabs_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const sc_view_t *v = sc_view_get(idx);
    bool on = sc_adv_tab_enabled(idx);
    snprintf(buf, len, "%-14s %s", v ? v->title : "?", on ? "ON" : "off");
    *colour = on ? UI_THEME_INK : UI_THEME_MUTED;
}

static const sc_page_t *tabs_tap(uint8_t idx)
{

    if (sc_adv_tab_enabled(idx)) {
        uint8_t on = 0;
        for (uint8_t i = 0; i < sc_view_count(); i++) on += sc_adv_tab_enabled(i);
        if (on <= 1) {
            ESP_LOGI(TAG, "adv: refusing to disable the last view");
            return NULL;
        }
    }
    s_tab_mask ^= (uint16_t)(1u << idx);
    return NULL;
}

static const sc_page_t page_tabs = {
    .title     = "TABS",
    .row_count = tabs_rows,
    .row_text  = tabs_row_text,
    .on_row    = tabs_tap,
};

static uint8_t s_dev_idx;

static uint8_t wifi_rows(void)
{
    sc_view_data_t d = sc_adv_view_data();
    return (d.score_count > 255) ? 255 : (uint8_t)d.score_count;
}

static const char *canary_mark_word(const uint8_t bssid[6])
{
    switch (canary_seen_get(bssid)) {
    case CANARY_SEEN_CLEAN:   return "ok";
    case CANARY_SEEN_CONCERN: return "!";
    case CANARY_SEEN_FAILED:  return "?";
    default:                  return NULL;
    }
}

static void wifi_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) return;
    const ap_score_t *a = &d.scores[idx];

    const char *mark = canary_mark_word(a->bssid);
    snprintf(buf, len, "%4d %s%s%s", (int)a->rssi,
             mark ? mark : "", mark ? " " : "",
             a->ssid[0] ? a->ssid : "<hidden>");

    if (a->threat_level >= THREAT_HIGH)        *colour = UI_THEME_AVOID;
    else if (a->threat_level >= THREAT_MEDIUM) *colour = UI_THEME_CAUTION;
    else if (a->auth == WIFI_AUTH_OPEN)        *colour = UI_THEME_OK;
}

static const sc_page_t page_canary_consent;
static uint8_t s_canary_bssid[6];
static bool    s_canary_has_pick;

#define CANARY_BTN_H  11

static void wifi_detail_render(uint8_t page)
{
    sc_view_data_t d = sc_adv_view_data();

    if (s_dev_idx >= d.score_count) {
        display_page_begin();
        display_draw_string(UI_WIN_X, 30, "Gone since the last scan.",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    const ap_score_t *a = &d.scores[s_dev_idx];
    vetter_result_t vr;
    vetter_run(a, d.ble, &vr);

    display_details_set_replay(sc_adv_playback_id() != NULL);

    const canary_seen_rec_t *cr = canary_seen_find(a->bssid);
    uint8_t base = display_details_wifi_adv(a, &vr, d.ble, 0);
    if (!base) base = 1;
    if (cr && page == base) {
        display_page_begin();

        display_details_chrome_actions("CANARY", page, base + 1, "Next", "Sel");
        int y = UI_CARD_TOP;
        char b[48];

        y = display_draw_card_line(y,
            cr->verdict == CANARY_SEEN_CLEAN   ? "TESTED - nothing looked wrong"
          : cr->verdict == CANARY_SEEN_CONCERN ? "TESTED - something looked wrong"
          : cr->verdict == CANARY_SEEN_FAILED  ? "TESTED - could not complete"
                                               : "TESTED",
            cr->verdict == CANARY_SEEN_CLEAN   ? COLOR_SAFE
          : cr->verdict == CANARY_SEEN_CONCERN ? COLOR_CAUTION : UI_THEME_MUTED);

        if (cr->got_ip) {
            snprintf(b, sizeof(b), "%u.%u.%u.%u",
                     (unsigned)(cr->ip & 0xFF), (unsigned)((cr->ip >> 8) & 0xFF),
                     (unsigned)((cr->ip >> 16) & 0xFF), (unsigned)((cr->ip >> 24) & 0xFF));
            y = display_draw_card_row(y, "It gave us", b, UI_THEME_MUTED, UI_THEME_INK);
            snprintf(b, sizeof(b), "%u.%u.%u.%u",
                     (unsigned)(cr->gateway & 0xFF), (unsigned)((cr->gateway >> 8) & 0xFF),
                     (unsigned)((cr->gateway >> 16) & 0xFF), (unsigned)((cr->gateway >> 24) & 0xFF));
            y = display_draw_card_row(y, "Gateway", b, UI_THEME_MUTED, UI_THEME_INK);
        } else {
            y = display_draw_card_row(y, "Address", "never given",
                                      UI_THEME_MUTED, COLOR_CAUTION);
        }

        if (cr->dns_ran)
            y = display_draw_card_row(y, "DNS",
                cr->dns_rewrites ? "invents names" : "honest",
                UI_THEME_MUTED, cr->dns_rewrites ? COLOR_CAUTION : COLOR_SAFE);
        if (cr->http_ran) {
            snprintf(b, sizeof(b), "%s (%d)",
                     canary_portal_str((canary_portal_t)cr->portal),
                     (int)cr->http_status);
            y = display_draw_card_row(y, "Web", b, UI_THEME_MUTED,
                cr->portal == CANARY_PORTAL_NONE ? COLOR_SAFE : COLOR_CAUTION);
        }
        if (cr->tls_ran) {
            y = display_draw_card_row(y, "HTTPS",
                cr->tls_ok ? "chain verified" : "could not verify",
                UI_THEME_MUTED, cr->tls_ok ? COLOR_SAFE : COLOR_CAUTION);
            if (cr->tls_no_clock)
                y = display_draw_card_line(y,
                    "No trusted clock, so certificate dates were not checked.",
                    UI_THEME_MUTED);
        }
        (void)y;
        return;
    }

    const int strip = g_ui_strip_h;
    if (page == 0) g_ui_strip_h += CANARY_BTN_H;
    display_details_wifi_adv(a, &vr, d.ble, page);
    g_ui_strip_h = strip;

    if (page == 0) {
        const int by = UI_WIN_Y + UI_WIN_H - CANARY_BTN_H;
        bool on = canary_is_enabled();
        display_draw_string(UI_WIN_X, by + 1, "[ CANARY TEST ]",
                            on ? COLOR_CAUTION : UI_THEME_MUTED, UI_THEME_BG, 1);
    }
}

static bool wifi_detail_tap(int x, int y)
{
    (void)x;
    if (sc_adv_page_index() != 0) return false;
    const int by = UI_WIN_Y + UI_WIN_H - CANARY_BTN_H;
    if (y < by) return false;

    sc_view_data_t d = sc_adv_view_data();
    if (s_dev_idx >= d.score_count) return true;
    memcpy(s_canary_bssid, d.scores[s_dev_idx].bssid, 6);
    s_canary_has_pick = true;
    sc_adv_push_page(&page_canary_consent);
    return true;
}

static uint8_t wifi_detail_pages(void)
{
    sc_view_data_t d = sc_adv_view_data();
    if (s_dev_idx >= d.score_count) return 1;

    const ap_score_t *a = &d.scores[s_dev_idx];
    vetter_result_t vr;
    vetter_run(a, d.ble, &vr);
    uint8_t n = display_details_wifi_adv(a, &vr, d.ble, 0);
    if (!n) n = 1;

    if (canary_seen_find(a->bssid)) n++;
    return n;
}

static sc_page_t page_wifi_detail = {
    .title         = "NETWORK",
    .render_custom = wifi_detail_render,
    .page_count    = wifi_detail_pages,
    .on_tap        = wifi_detail_tap,
};

static const ap_score_t *canary_subject(void)
{
    if (!s_canary_has_pick) return NULL;
    sc_view_data_t d = sc_adv_view_data();
    for (uint16_t i = 0; i < d.score_count; i++)
        if (memcmp(d.scores[i].bssid, s_canary_bssid, 6) == 0) return &d.scores[i];
    return NULL;
}

static canary_target_t canary_subject_target(void)
{
    canary_target_t t = {0};
    const ap_score_t *ap = canary_subject();
    if (!ap) return t;
    memcpy(t.bssid, ap->bssid, 6);
    snprintf(t.ssid, sizeof(t.ssid), "%s", ap->ssid);
    t.channel  = ap->channel;
    t.band_5g  = ap->band_5g;
    t.authmode = (uint32_t)ap->auth;
    return t;
}

static void canary_consent_render(uint8_t page)
{
    (void)page;
    display_page_begin();
    display_details_chrome_actions("CANARY TEST", 0, 1, "Next", "Sel");

    const ap_score_t *ap = canary_subject();
    int y = UI_CARD_TOP;
    if (!ap) {
        display_draw_empty("Gone since the last scan.", UI_THEME_MUTED);
        return;
    }

    canary_target_t t = canary_subject_target();
    canary_eligibility_t el = canary_eligible(&t, CANARY_LAUNCH_USER,
                                              canary_has_credential());

    y = display_draw_card_line(y, ap->ssid[0] ? ap->ssid : "<hidden>",
                               UI_THEME_TITLE);

    y = display_draw_card_line(y,
        "This joins the network the way a phone does: it associates, and asks "
        "for an address. That is all it sends.", UI_THEME_INK);
    y = display_draw_card_line(y,
        "It does not scan the network, touch other devices on it, or send any "
        "traffic of its own.", UI_THEME_MUTED);
    y = display_draw_card_line(y, "", UI_THEME_INK);
    y = display_draw_card_line(y,
        "Scanning stops until it finishes. The device joins under a random "
        "address with no name.", UI_THEME_MUTED);
    y = display_draw_card_line(y, "", UI_THEME_INK);

    if (el == CANARY_ELIGIBLE) {
        y = display_draw_card_line(y, canary_target_is_open(&t)
            ? "This network is open - no password needed."
            : "Using the password you entered.", COLOR_SAFE);
        y = display_draw_card_line(y, "Press [Sel] to run it.", UI_THEME_MUTED);
    } else if (el == CANARY_INELIGIBLE_NEEDS_PASS) {
        y = display_draw_card_line(y, "Needs the password.", COLOR_CAUTION);
        y = display_draw_card_line(y, "Press [Sel] to type it.", UI_THEME_MUTED);
    } else {
        y = display_draw_card_line(y, canary_eligibility_str(el), COLOR_CAUTION);
    }
    (void)y;
}

static const sc_page_t page_canary_result;

static const sc_page_t page_canary_result;

static void canary_progress_render(uint8_t page)
{
    (void)page;
    display_page_begin();
    display_details_chrome_actions("RUNNING", 0, 1, "Next", "Sel");

    static const canary_phase_t ORDER[] = {
        CANARY_PHASE_STARTING, CANARY_PHASE_VERIFYING, CANARY_PHASE_JOINING,
        CANARY_PHASE_ADDRESS,  CANARY_PHASE_TESTING,
    };
    const canary_phase_t now = canary_phase();

    int y = UI_CARD_TOP;
    y = display_draw_card_line(y, canary_target()->ssid[0]
                                  ? canary_target()->ssid : "network",
                               UI_THEME_TITLE);

    for (unsigned i = 0; i < sizeof(ORDER) / sizeof(ORDER[0]); i++) {

        const char *mark = (now > ORDER[i]) ? "done "
                         : (now == ORDER[i]) ? " ... " : "     ";
        uint16_t col = (now > ORDER[i]) ? COLOR_SAFE
                     : (now == ORDER[i]) ? UI_THEME_INK : UI_THEME_MUTED;
        y = display_draw_card_row(y, canary_phase_str(ORDER[i]), mark, col, col);
    }

    y = display_draw_card_line(y, "", UI_THEME_INK);
    y = display_draw_card_line(y,
        "It leaves the network on its own as soon as the answers are in.",
        UI_THEME_MUTED);
    (void)y;
}

static const sc_page_t page_canary_progress = {
    .title         = "RUNNING",
    .render_custom = canary_progress_render,
};

const sc_page_t *sc_adv_canary_progress_page(void) { return &page_canary_progress; }
const sc_page_t *sc_adv_canary_result_page(void)   { return &page_canary_result; }

static const sc_page_t *canary_consent_act(uint8_t idx)
{
    (void)idx;
    canary_target_t t = canary_subject_target();
    canary_eligibility_t el =
        canary_eligible(&t, CANARY_LAUNCH_USER, canary_has_credential());

    if (el == CANARY_INELIGIBLE_NEEDS_PASS) return canary_keypad_open();
    if (el != CANARY_ELIGIBLE) return NULL;

    if (canary_start_async(&t, CANARY_LAUNCH_USER) != ESP_OK) return NULL;
    return &page_canary_progress;
}

static const sc_page_t page_canary_consent = {
    .title         = "CANARY TEST",
    .render_custom = canary_consent_render,
    .on_row        = canary_consent_act,
};

static const sc_page_t page_canary;

static void canary_ip4(char *b, size_t n, uint32_t ip)
{
    if (!ip) { snprintf(b, n, "none"); return; }
    snprintf(b, n, "%u.%u.%u.%u",
             (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
             (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));
}

static canary_seen_t canary_result_verdict(void)
{
    const canary_seen_rec_t *r = canary_seen_find(canary_last_target()->bssid);
    return r ? (canary_seen_t)r->verdict : CANARY_SEEN_NONE;
}

static bool canary_result_joined(void)
{
    const canary_assoc_result_t *a = canary_assoc_result();
    return a->verified && a->joined && a->got_ip;
}

static uint8_t canary_result_pages(void) { return canary_result_joined() ? 2 : 1; }

static void canary_result_render(uint8_t page)
{
    display_page_begin();
    display_details_chrome_actions("RESULT", page, canary_result_pages(),
                                   "Next", "Sel");

    const canary_assoc_result_t *a = canary_assoc_result();
    char buf[48];
    int y = UI_CARD_TOP;

    if (!a->verified) {
        y = display_draw_card_line(y, "TARGET CHANGED", COLOR_CAUTION);
        y = display_draw_card_line(y,
            "The access point was not there any more when the test started. "
            "Nothing was joined.", UI_THEME_INK);
        y = display_draw_card_line(y, "[Sel] what was tried.", UI_THEME_MUTED);
        (void)y;
        return;
    }
    if (!a->joined) {
        y = display_draw_card_line(y, "COULD NOT JOIN", COLOR_CAUTION);

        if (a->join_timed_out) {
            y = display_draw_card_row(y, "No answer", "timed out",
                                      UI_THEME_MUTED, UI_THEME_INK);
            y = display_draw_card_line(y,
                "It never accepted and never refused. That is usually a wrong "
                "password on a network that drops silently, or an access point "
                "too weak to finish the handshake.", UI_THEME_INK);
        } else {
            snprintf(buf, sizeof(buf), "%u", (unsigned)a->disconnect_reason);
            y = display_draw_card_row(y, "Refused", buf,
                                      UI_THEME_MUTED, UI_THEME_INK);
            y = display_draw_card_line(y,
                canary_disc_reason_str(a->disconnect_reason), UI_THEME_INK);
        }
        y = display_draw_card_line(y, "[Sel] what was tried.", UI_THEME_MUTED);
        (void)y;
        return;
    }
    if (!a->got_ip) {
        y = display_draw_card_line(y, "NO ADDRESS", COLOR_CAUTION);
        y = display_draw_card_line(y,
            "It let us on but never gave us an address. That is itself worth "
            "knowing about a network.", UI_THEME_INK);
        y = display_draw_card_line(y, "[Sel] what was tried.", UI_THEME_MUTED);
        (void)y;
        return;
    }

    const canary_tests_result_t *t = canary_tests_result();

    if (page == 0) {
        y = display_draw_card_line(y, "JOINED", COLOR_SAFE);

        switch (canary_result_verdict()) {
        case CANARY_SEEN_CLEAN:
            y = display_draw_card_line(y, "Nothing looked wrong.", COLOR_SAFE);
            break;
        case CANARY_SEEN_CONCERN:
            y = display_draw_card_line(y, "Something looked wrong.", COLOR_CAUTION);
            break;
        case CANARY_SEEN_FAILED:
            y = display_draw_card_line(y, "The questions were not answered.",
                                       COLOR_CAUTION);
            break;
        default:
            y = display_draw_card_line(y, "Not assessed.", UI_THEME_MUTED);
            break;
        }

        canary_ip4(buf, sizeof(buf), a->ip);
        y = display_draw_card_row(y, "Address", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->gateway);
        y = display_draw_card_row(y, "Gateway", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->dns1);
        y = display_draw_card_row(y, "DNS", buf, UI_THEME_MUTED, UI_THEME_INK);
        snprintf(buf, sizeof(buf), "%u ms", (unsigned)a->elapsed_ms);
        y = display_draw_card_row(y, "Took", buf, UI_THEME_MUTED, UI_THEME_INK);

        y = display_draw_card_line(y, "", UI_THEME_INK);
        y = display_draw_card_line(y,
            "[Next] what it answered.  [Sel] the evidence.", UI_THEME_MUTED);
        (void)y;
        return;
    }

    y = display_draw_card_line(y, "WHAT IT ANSWERED", UI_THEME_TITLE);

    if (t->dns_ran)
        y = display_draw_card_row(y, "DNS",
            t->dns_rewrites ? "invents names" : "honest", UI_THEME_MUTED,
            t->dns_rewrites ? COLOR_CAUTION : COLOR_SAFE);
    if (t->http_ran)
        y = display_draw_card_row(y, "Web",
            t->portal == CANARY_PORTAL_NONE ? "untouched"
                                            : canary_portal_str(t->portal),
            UI_THEME_MUTED,
            t->portal == CANARY_PORTAL_NONE ? COLOR_SAFE : COLOR_CAUTION);
    if (t->tls_ran) {
        y = display_draw_card_row(y, "HTTPS",
            t->tls_ok ? "chain verified" : "could not verify", UI_THEME_MUTED,
            t->tls_ok ? COLOR_SAFE : COLOR_CAUTION);
        if (t->tls_no_trusted_clock)
            y = display_draw_card_line(y,
                "No trusted clock, so certificate dates were not checked.",
                UI_THEME_MUTED);
    }
    if (!t->dns_ran && !t->http_ran && !t->tls_ran)
        y = display_draw_card_line(y,
            "It joined, but the questions were never asked.", COLOR_CAUTION);

    const canary_disconnect_proof_t *d = canary_disconnect_proof();
    y = display_draw_card_line(y, "", UI_THEME_INK);
    if (d->checked && d->ap_info_gone && d->ip_released && d->radio_returned)
        y = display_draw_card_line(y,
            "LEFT THE NETWORK - no access point, no address, radio back to "
            "scanning.", COLOR_SAFE);
    else if (d->checked)
        y = display_draw_card_line(y,
            "STILL CONNECTED - the teardown did not complete.", COLOR_DANGER);
    else
        y = display_draw_card_line(y, "Disconnect not yet verified.",
                                   COLOR_CAUTION);

    y = display_draw_card_line(y, "[Sel] the evidence behind this.",
                               UI_THEME_MUTED);
    (void)y;
}

static uint8_t canary_detail_pages(void) { return 4; }

static void canary_detail_render(uint8_t page)
{
    static const char *const TITLES[] = {
        "THE NETWORK", "THE ADDRESS", "THE ANSWERS", "ASSESSMENT",
    };
    if (page > 3) page = 3;

    display_page_begin();
    display_details_chrome_actions(TITLES[page], page, 4, "Next", "Sel");

    const canary_target_t          *g = canary_last_target();
    const canary_assoc_result_t    *a = canary_assoc_result();
    const canary_tests_result_t    *t = canary_tests_result();
    const canary_disconnect_proof_t*d = canary_disconnect_proof();

    char buf[64];
    int y = UI_CARD_TOP;

    switch (page) {
    case 0:

        y = display_draw_card_line(y, g->ssid[0] ? g->ssid : "<hidden>",
                                   UI_THEME_TITLE);
        snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                 g->bssid[0], g->bssid[1], g->bssid[2],
                 g->bssid[3], g->bssid[4], g->bssid[5]);
        y = display_draw_card_row(y, "Asked for", buf, UI_THEME_MUTED, UI_THEME_INK);
        snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                 a->actual_bssid[0], a->actual_bssid[1], a->actual_bssid[2],
                 a->actual_bssid[3], a->actual_bssid[4], a->actual_bssid[5]);
        y = display_draw_card_row(y, "Joined", a->joined ? buf : "nothing",
                                  UI_THEME_MUTED,
                                  a->bssid_matched ? COLOR_SAFE : COLOR_CAUTION);
        y = display_draw_card_row(y, "Same one",
            !a->joined ? "did not join" : a->bssid_matched ? "yes" : "NO",
            UI_THEME_MUTED,
            !a->joined ? UI_THEME_MUTED : a->bssid_matched ? COLOR_SAFE : COLOR_DANGER);
        snprintf(buf, sizeof(buf), "%u  %s", (unsigned)g->channel,
                 g->band_5g ? "5 GHz" : "2.4 GHz");
        y = display_draw_card_row(y, "Channel", buf, UI_THEME_MUTED, UI_THEME_INK);
        y = display_draw_card_row(y, "Security",
                                  display_auth_word((wifi_auth_mode_t)g->authmode),
                                  UI_THEME_MUTED, UI_THEME_INK);
        snprintf(buf, sizeof(buf), "%d dBm", (int)a->rssi);
        y = display_draw_card_row(y, "Signal", a->joined ? buf : "-",
                                  UI_THEME_MUTED, UI_THEME_INK);
        y = display_draw_card_row(y, "Seen first",
            a->verified ? "on air, passively" : "gone",
            UI_THEME_MUTED, a->verified ? COLOR_SAFE : COLOR_CAUTION);
        break;

    case 1:

        if (!a->got_ip) {
            y = display_draw_card_line(y, "No address was ever given.",
                                       COLOR_CAUTION);
            break;
        }
        canary_ip4(buf, sizeof(buf), a->ip);
        y = display_draw_card_row(y, "Address", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->netmask);
        y = display_draw_card_row(y, "Mask", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->gateway);
        y = display_draw_card_row(y, "Gateway", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->dns1);
        y = display_draw_card_row(y, "DNS 1", buf, UI_THEME_MUTED, UI_THEME_INK);
        canary_ip4(buf, sizeof(buf), a->dns2);
        y = display_draw_card_row(y, "DNS 2", buf, UI_THEME_MUTED, UI_THEME_INK);
        snprintf(buf, sizeof(buf), "%u ms", (unsigned)a->elapsed_ms);
        y = display_draw_card_row(y, "Join took", buf, UI_THEME_MUTED, UI_THEME_INK);
        snprintf(buf, sizeof(buf), "%u ms", (unsigned)t->elapsed_ms);
        y = display_draw_card_row(y, "Tests took", buf, UI_THEME_MUTED, UI_THEME_INK);
        y = display_draw_card_line(y,
            "A private address is normal and means nothing on its own.",
            UI_THEME_MUTED);
        break;

    case 2:

        if (!t->dns_ran && !t->http_ran && !t->tls_ran) {
            y = display_draw_card_line(y,
                "The questions were never asked - the test did not get that "
                "far.", COLOR_CAUTION);
            break;
        }
        if (t->dns_ran) {
            canary_ip4(buf, sizeof(buf), t->dns_known_ip);
            y = display_draw_card_row(y, "Real name",
                t->dns_known_ok ? buf : "no answer", UI_THEME_MUTED,
                t->dns_known_ok ? COLOR_SAFE : COLOR_CAUTION);
            canary_ip4(buf, sizeof(buf), t->dns_invalid_ip);
            y = display_draw_card_row(y, "Made-up",
                t->dns_invalid_answered ? buf : "refused, correctly",
                UI_THEME_MUTED,
                t->dns_invalid_answered ? COLOR_CAUTION : COLOR_SAFE);
        }
        if (t->http_ran) {
            snprintf(buf, sizeof(buf), "%d", t->http_status);
            y = display_draw_card_row(y, "HTTP", buf, UI_THEME_MUTED, UI_THEME_INK);
            if (t->http_location[0])
                y = display_draw_card_row(y, "Sent to", t->http_location,
                                          UI_THEME_MUTED, COLOR_CAUTION);
            if (t->http_date[0])
                y = display_draw_card_row(y, "Its clock", t->http_date,
                                          UI_THEME_MUTED, UI_THEME_INK);
            y = display_draw_card_row(y, "Portal", canary_portal_str(t->portal),
                UI_THEME_MUTED,
                t->portal == CANARY_PORTAL_NONE ? COLOR_SAFE : COLOR_CAUTION);
        }
        if (t->tls_ran) {
            if (t->tls_ok) {
                y = display_draw_card_row(y, "HTTPS", "chain verified",
                                          UI_THEME_MUTED, COLOR_SAFE);
            } else {
                snprintf(buf, sizeof(buf), "failed (-0x%04X)",
                         (unsigned)(-t->tls_err));
                y = display_draw_card_row(y, "HTTPS", buf,
                                          UI_THEME_MUTED, COLOR_CAUTION);
            }
        }
        break;

    default:

        switch (canary_result_verdict()) {
        case CANARY_SEEN_CLEAN:
            y = display_draw_card_line(y, "NOTHING LOOKED WRONG", COLOR_SAFE);
            break;
        case CANARY_SEEN_CONCERN:
            y = display_draw_card_line(y, "SOMETHING LOOKED WRONG", COLOR_CAUTION);
            break;
        case CANARY_SEEN_FAILED:
            y = display_draw_card_line(y, "COULD NOT COMPLETE", COLOR_CAUTION);
            break;
        default:
            y = display_draw_card_line(y, "NOT ASSESSED", UI_THEME_MUTED);
            break;
        }

        if (t->dns_ran)
            y = display_draw_card_line(y, t->dns_rewrites
                ? "The resolver answered for a name that cannot exist. It is "
                  "redirecting names, not just resolving them."
                : "A name that cannot exist was refused, as it should be.",
                t->dns_rewrites ? COLOR_CAUTION : UI_THEME_MUTED);
        if (t->http_ran)
            y = display_draw_card_line(y, t->portal == CANARY_PORTAL_NONE
                ? "Plain web traffic was passed through untouched."
                : "Plain web traffic was intercepted. That is what a sign-in "
                  "page is; it is not by itself an attack.",
                t->portal == CANARY_PORTAL_NONE ? UI_THEME_MUTED : COLOR_CAUTION);
        if (t->tls_ran)
            y = display_draw_card_line(y, t->tls_ok
                ? "An encrypted connection verified against the built-in "
                  "certificates. Nothing was standing in the middle of it."
                : "An encrypted connection could NOT be verified. Worth "
                  "knowing before signing in to anything here.",
                t->tls_ok ? UI_THEME_MUTED : COLOR_CAUTION);
        if (t->tls_no_trusted_clock)
            y = display_draw_card_line(y,
                "The device has no trusted clock, so certificate dates were "
                "not checked. The chain was.", UI_THEME_MUTED);

        y = display_draw_card_line(y, "", UI_THEME_INK);
        y = display_draw_card_line(y,
            "This is four requests' worth of evidence about one moment. It "
            "does not say the network is safe.", COLOR_CAUTION);
        if (d->checked && !(d->ap_info_gone && d->ip_released && d->radio_returned))
            y = display_draw_card_line(y,
                "The device may still be on this network.", COLOR_DANGER);
        break;
    }

    (void)y;
    display_card_overflow_note();
}

static const sc_page_t page_canary_detail = {
    .title         = "EVIDENCE",
    .render_custom = canary_detail_render,
    .page_count    = canary_detail_pages,
};

static const sc_page_t *canary_result_act(uint8_t idx)
{
    (void)idx;
    return &page_canary_detail;
}

static bool canary_result_back(void)
{
    canary_exit(CANARY_END_DONE);
    canary_keypad_reset();
    return sc_adv_pop_to(&page_canary);
}

static const sc_page_t page_canary_result = {
    .title         = "RESULT",
    .render_custom = canary_result_render,
    .page_count    = canary_result_pages,
    .on_row        = canary_result_act,
    .on_back       = canary_result_back,
};

static const sc_page_t *wifi_tap(uint8_t idx)
{
    s_dev_idx = idx;
    return &page_wifi_detail;
}

static sc_icon_id_t icon_for_class(uint8_t cls)
{
    switch (cls) {
    case EUI_CLASS_TRACKER:            return SC_IC_TRACKER;
    case EUI_CLASS_DRONE:              return SC_IC_DRONE;

    case EUI_CLASS_SURVEILLANCE_CAM:
    case EUI_CLASS_SURVEILLANCE_OUI:   return SC_IC_CAMERA;

    case EUI_CLASS_INVESTIGATION:
    case EUI_CLASS_ROGUE_HW_OUI:
    case EUI_CLASS_ATTACK_SIGNAL:      return SC_IC_POLICE;
    case EUI_CLASS_MEDICAL:            return SC_IC_RESPONDER;

    case EUI_CLASS_VEHICLE:
    case EUI_CLASS_AUTOMOTIVE:         return SC_IC_CAR;

    case EUI_CLASS_PHONE:
    case EUI_CLASS_MOBILE:             return SC_IC_PHONE;
    case EUI_CLASS_LAPTOP:
    case EUI_CLASS_TABLET:             return SC_IC_LAPTOP;
    case EUI_CLASS_WEARABLE:           return SC_IC_WATCH;
    case EUI_CLASS_SMART_GLASSES:      return SC_IC_GLASSES;
    case EUI_CLASS_AUDIO:              return SC_IC_AUDIO;

    case EUI_CLASS_ENTERPRISE_AP:      return SC_IC_ROUTER_ENT;
    case EUI_CLASS_CONSUMER_AP:
    case EUI_CLASS_INFRASTRUCTURE:     return SC_IC_ROUTER;

    case EUI_CLASS_MAKER_BOARD:
    case EUI_CLASS_DEV_MODULE:         return SC_IC_CHIP;
    case EUI_CLASS_IOT_HUB:
    case EUI_CLASS_IOT_LEAF:           return SC_IC_CLOUD;
    case EUI_CLASS_BEACON:             return SC_IC_SIGNAL;
    case EUI_CLASS_ACCESS_CONTROL:     return SC_IC_PRIVACY;
    case EUI_CLASS_POS_PAYMENT:        return SC_IC_NIC;

    default:                           return SC_IC_RADIO;
    }
}

static sc_icon_id_t wifi_icon(uint8_t idx)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) return SC_ICON_COUNT;
    const ap_score_t *a = &d.scores[idx];

    if (canary_seen_get(a->bssid) != CANARY_SEEN_NONE) return SC_IC_CANARY;

    if (a->auth == WIFI_AUTH_OPEN || a->auth == WIFI_AUTH_WEP) return SC_IC_ALERT;
    if (a->auth == WIFI_AUTH_ENTERPRISE)                       return SC_IC_ROUTER_ENT;

    if (a->device_class != EUI_CLASS_UNKNOWN)
        return icon_for_class(a->device_class);

    if (a->radio_count > 1) return SC_IC_ROUTER_ENT;
    return SC_IC_ROUTER;
}

static const sc_page_t page_wifi = {
    .title     = "WI-FI",
    .row_count = wifi_rows,
    .row_text  = wifi_row_text,
    .on_row    = wifi_tap,
    .row_icon  = wifi_icon,
};

static uint8_t ble_rows(void)
{
    sc_view_data_t d = sc_adv_view_data();
    uint16_t n = d.ble ? d.ble->count : 0;
    return (n > 255) ? 255 : (uint8_t)n;
}

static void ble_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    sc_view_data_t d = sc_adv_view_data();
    if (!d.ble || idx >= d.ble->count) return;
    const ble_device_t *b = &d.ble->devices[idx];

    const char *label = b->name[0]   ? b->name
                      : b->vendor[0] ? b->vendor
                                     : "(unnamed)";
    snprintf(buf, len, "%4d %s", (int)b->rssi, label);

    if (b->threat_level >= THREAT_HIGH)        *colour = UI_THEME_AVOID;
    else if (b->threat_level >= THREAT_MEDIUM) *colour = UI_THEME_CAUTION;
    else if (!b->name[0])                      *colour = UI_THEME_MUTED;
}

static void ble_detail_render(uint8_t page)
{
    sc_view_data_t d = sc_adv_view_data();

    if (!d.ble || s_dev_idx >= d.ble->count) {
        display_page_begin();
        display_draw_string(UI_WIN_X, 30, "Gone since the last scan.",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    const ble_device_t *b = &d.ble->devices[s_dev_idx];
    display_details_set_replay(sc_adv_playback_id() != NULL);
    display_details_ble_adv(b, d.scores, d.score_count, page);
}

static uint8_t ble_detail_pages(void)
{
    sc_view_data_t d = sc_adv_view_data();
    if (!d.ble || s_dev_idx >= d.ble->count) return 1;
    uint8_t n = display_details_ble_adv(&d.ble->devices[s_dev_idx],
                                        d.scores, d.score_count, 0);
    return n ? n : 1;
}

static sc_page_t page_ble_detail = {
    .title         = "DEVICE",
    .render_custom = ble_detail_render,
    .page_count    = ble_detail_pages,
};

static const sc_page_t *ble_tap(uint8_t idx)
{
    s_dev_idx = idx;
    return &page_ble_detail;
}

static sc_icon_id_t ble_icon(uint8_t idx)
{
    sc_view_data_t d = sc_adv_view_data();
    if (!d.ble || idx >= d.ble->count) return SC_ICON_COUNT;
    const ble_device_t *b = &d.ble->devices[idx];

    if (b->drone.id[0])            return SC_IC_DRONE;
    if (capture_tracker_kind(b))   return SC_IC_TRACKER;
    return icon_for_class(ble_effective_class(b));
}

static const sc_page_t page_ble = {
    .title     = "BLUETOOTH",
    .row_count = ble_rows,
    .row_text  = ble_row_text,
    .on_row    = ble_tap,
    .row_icon  = ble_icon,
};

const sc_page_t *sc_adv_device_page_for(const uint8_t mac[6])
{
    if (!mac) return NULL;
    sc_view_data_t d = sc_adv_view_data();

    for (uint16_t i = 0; i < d.score_count && i < 255; i++) {
        if (memcmp(d.scores[i].bssid, mac, 6) != 0) continue;
        s_dev_idx = (uint8_t)i;
        return &page_wifi_detail;
    }

    if (d.ble) {
        for (uint16_t i = 0; i < d.ble->count && i < 255; i++) {
            if (memcmp(d.ble->devices[i].addr, mac, 6) != 0) continue;
            s_dev_idx = (uint8_t)i;
            return &page_ble_detail;
        }
    }
    return NULL;
}

static uint8_t s_clu_idx;

static const pdc_cluster_t *clu_current(void)
{
    return (s_clu_idx < pdc_cluster_count()) ? pdc_cluster_get(s_clu_idx) : NULL;
}

static const char *clu_member_name(const pdc_member_t *m, int8_t *rssi_out)
{
    sc_view_data_t d = sc_adv_view_data();

    if (m->kind == PDC_NODE_WIFI) {
        if (m->idx >= d.score_count) return NULL;
        const ap_score_t *a = &d.scores[m->idx];
        if (rssi_out) *rssi_out = a->rssi;
        return a->ssid[0] ? a->ssid : (a->vendor[0] ? a->vendor : "<hidden>");
    }

    if (!d.ble || m->idx >= d.ble->count) return NULL;
    const ble_device_t *b = &d.ble->devices[m->idx];
    if (rssi_out) *rssi_out = b->rssi;
    return b->name[0] ? b->name : (b->vendor[0] ? b->vendor : "(unnamed)");
}

static uint8_t clu_lead(void)
{
    return pdc_edges_dropped() ? 1 : 0;
}

static uint8_t ble_filtered_count(bool (*match)(const ble_device_t *));
static int     ble_filtered_idx(bool (*match)(const ble_device_t *), uint8_t n);

typedef enum {
    CLG_VEHICLE = 0, CLG_NETWORK, CLG_BLUETOOTH,
    CLG_NIC, CLG_SUPPRESSED, CLG_PRIVACY,

    CLG_ENV,
    CLG_N
} clu_group_t;

static uint8_t s_clu_group;

static bool clu_in_group(const pdc_cluster_t *c, uint8_t g)
{
    if (!c) return false;
    if (c->kind == PDC_CLUSTER_VEHICLE) return g == CLG_VEHICLE;

    bool has_wifi = false;
    for (uint8_t i = 0; i < c->member_count; i++)
        if (c->members[i].kind == PDC_NODE_WIFI) { has_wifi = true; break; }

    return g == (has_wifi ? CLG_NETWORK : CLG_BLUETOOTH);
}

static uint8_t clu_group_count(uint8_t g)
{
    uint8_t n = 0;
    for (uint8_t i = 0; i < pdc_cluster_count(); i++)
        if (clu_in_group(pdc_cluster_get(i), g)) n++;
    return n;
}

static uint8_t clu_group_nth(uint8_t g, uint8_t n)
{
    uint8_t seen = 0;
    for (uint8_t i = 0; i < pdc_cluster_count(); i++) {
        if (!clu_in_group(pdc_cluster_get(i), g)) continue;
        if (seen == n) return i;
        seen++;
    }
    return 255;
}

static uint8_t clu_nic_count(void)
{
    sc_view_data_t d = sc_adv_view_data();
    uint8_t n = 0;
    for (uint16_t i = 0; i < d.score_count && n < 255; i++)
        if (!d.scores[i].suppressed && d.scores[i].sibling_count) n++;
    return n;
}

static int clu_nic_idx(uint8_t row)
{
    sc_view_data_t d = sc_adv_view_data();
    uint8_t seen = 0;
    for (uint16_t i = 0; i < d.score_count; i++) {
        if (d.scores[i].suppressed || !d.scores[i].sibling_count) continue;
        if (seen == row) return (int)i;
        seen++;
    }
    return -1;
}

static bool is_suppressed_ble(const ble_device_t *b) { return b->suppressed; }

static uint8_t clu_supp_count(void) { return ble_filtered_count(is_suppressed_ble); }

static uint8_t clusters_rows(void)
{

    if (sc_adv_playback_id()) return 0;
    return (uint8_t)(clu_lead() + clu_group_count(s_clu_group));
}

static void clusters_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    uint8_t lead = clu_lead();

    if (lead && idx == 0) {
        snprintf(buf, len, "%u links dropped",
                 (unsigned)pdc_edges_dropped());
        *colour = COLOR_CAUTION;
        return;
    }

    const pdc_cluster_t *c = pdc_cluster_get(clu_group_nth(s_clu_group,
                                                           (uint8_t)(idx - lead)));
    if (!c) return;

    const char *nm = (c->member_count > 0)
                   ? clu_member_name(&c->members[0], NULL) : NULL;

    if (nm) {
        snprintf(buf, len, "%ux %u%% %s",
                 (unsigned)c->total_members, (unsigned)c->confidence, nm);
    } else {

        const uint8_t *mac = (c->member_count > 0)
                           ? pdc_node_mac(c->members[0].kind, c->members[0].idx)
                           : NULL;
        if (mac)
            snprintf(buf, len, "%ux %u%% %02X:%02X:%02X",
                     (unsigned)c->total_members, (unsigned)c->confidence,
                     mac[0], mac[1], mac[2]);
        else
            snprintf(buf, len, "cluster %u  %ux",
                     (unsigned)(idx - lead), (unsigned)c->total_members);
    }

    *colour = (c->total_members > 1) ? UI_THEME_TITLE : UI_THEME_MUTED;
}

#define CLU_DETAIL_STATS 2

static uint8_t clu_detail_rows(void)
{
    const pdc_cluster_t *c = clu_current();
    if (!c) return 1;
    return (uint8_t)(CLU_DETAIL_STATS + c->member_count);
}

static void clu_detail_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const pdc_cluster_t *c = clu_current();
    if (!c) {
        snprintf(buf, len, "Gone since the last scan.");
        *colour = UI_THEME_MUTED;
        return;
    }

    if (idx == 0) {
        snprintf(buf, len, "%s   %u%% sure",
                 (c->kind == PDC_CLUSTER_VEHICLE) ? "One vehicle" : "One device",
                 (unsigned)c->confidence);
        *colour = UI_THEME_TITLE;
        return;
    }

    if (idx == 1) {

        if (c->total_members > c->member_count) {
            snprintf(buf, len, "%u radios, %u shown",
                     (unsigned)c->total_members, (unsigned)c->member_count);
            *colour = COLOR_CAUTION;
        } else {
            snprintf(buf, len, "%u radios", (unsigned)c->total_members);
            *colour = UI_THEME_MUTED;
        }
        return;
    }

    uint8_t mi = (uint8_t)(idx - CLU_DETAIL_STATS);
    if (mi >= c->member_count) return;

    const pdc_member_t *m = &c->members[mi];
    int8_t      rssi = 0;
    const char *nm   = clu_member_name(m, &rssi);

    if (!nm) {
        snprintf(buf, len, "(gone)");
        *colour = UI_THEME_MUTED;
        return;
    }

    snprintf(buf, len, "%4d %s", (int)rssi, nm);
    *colour = UI_THEME_INK;
}

static sc_icon_id_t clu_detail_icon(uint8_t idx)
{
    const pdc_cluster_t *c = clu_current();
    if (!c || idx < CLU_DETAIL_STATS) return SC_ICON_COUNT;

    uint8_t mi = (uint8_t)(idx - CLU_DETAIL_STATS);
    if (mi >= c->member_count) return SC_ICON_COUNT;

    const pdc_member_t *m = &c->members[mi];
    return (m->kind == PDC_NODE_WIFI) ? SC_IC_WIFI : SC_IC_BLE;
}

static const sc_page_t *clu_detail_tap(uint8_t idx)
{
    const pdc_cluster_t *c = clu_current();
    if (!c || idx < CLU_DETAIL_STATS) return NULL;

    uint8_t mi = (uint8_t)(idx - CLU_DETAIL_STATS);
    if (mi >= c->member_count) return NULL;

    const pdc_member_t *m = &c->members[mi];
    s_dev_idx = m->idx;
    return (m->kind == PDC_NODE_WIFI) ? &page_wifi_detail : &page_ble_detail;
}

static const sc_page_t page_clu_detail = {
    .title     = "CLUSTER",
    .row_count = clu_detail_rows,
    .row_text  = clu_detail_row_text,
    .on_row    = clu_detail_tap,
    .row_icon  = clu_detail_icon,
};

static const sc_page_t *clusters_tap(uint8_t idx)
{
    uint8_t lead = clu_lead();
    if (lead && idx == 0) return NULL;

    uint8_t ci = clu_group_nth(s_clu_group, (uint8_t)(idx - lead));
    if (ci >= pdc_cluster_count()) return NULL;

    s_clu_idx = ci;
    return &page_clu_detail;
}

static sc_icon_id_t clusters_icon(uint8_t idx)
{
    uint8_t lead = clu_lead();
    if (lead && idx == 0) return SC_IC_ALERT;

    const pdc_cluster_t *c = pdc_cluster_get(clu_group_nth(s_clu_group,
                                                           (uint8_t)(idx - lead)));
    if (!c) return SC_ICON_COUNT;
    return (c->kind == PDC_CLUSTER_VEHICLE) ? SC_IC_CAR : SC_IC_CHAIN;
}

static sc_page_t page_clusters = {
    .title     = "CLUSTERS",
    .row_count = clusters_rows,
    .row_text  = clusters_row_text,
    .on_row    = clusters_tap,
    .row_icon  = clusters_icon,
};

static uint8_t nic_rows(void) { return clu_nic_count(); }

static void nic_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    int i = clu_nic_idx(idx);
    if (i < 0) return;
    sc_view_data_t d = sc_adv_view_data();
    const ap_score_t *a = &d.scores[i];

    snprintf(buf, len, "%ux %s", (unsigned)(a->sibling_count + 1),
             a->ssid[0] ? a->ssid : (a->vendor[0] ? a->vendor : "<hidden>"));
    *colour = UI_THEME_INK;
}

static sc_icon_id_t nic_icon(uint8_t idx) { (void)idx; return SC_IC_NIC; }

static const sc_page_t *nic_tap(uint8_t idx)
{
    int i = clu_nic_idx(idx);
    if (i < 0) return NULL;
    s_dev_idx = (uint8_t)i;
    return &page_wifi_detail;
}

static const sc_page_t page_nic = {
    .title     = "NIC GROUPS",
    .row_count = nic_rows,
    .row_text  = nic_row_text,
    .on_row    = nic_tap,
    .row_icon  = nic_icon,
};

static uint8_t supp_rows(void) { return clu_supp_count(); }

static void supp_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    int i = ble_filtered_idx(is_suppressed_ble, idx);
    if (i < 0) return;
    sc_view_data_t d = sc_adv_view_data();
    const ble_device_t *b = &d.ble->devices[i];

    snprintf(buf, len, "%4d %s", (int)b->rssi,
             b->name[0] ? b->name : (b->vendor[0] ? b->vendor : "(unnamed)"));
    *colour = UI_THEME_MUTED;
}

static sc_icon_id_t supp_icon(uint8_t idx) { (void)idx; return SC_IC_BLE; }

static const sc_page_t *supp_tap(uint8_t idx)
{
    int i = ble_filtered_idx(is_suppressed_ble, idx);
    if (i < 0) return NULL;
    s_dev_idx = (uint8_t)i;
    return &page_ble_detail;
}

static const sc_page_t page_suppressed = {
    .title     = "SUPPRESSED",
    .row_count = supp_rows,
    .row_text  = supp_row_text,
    .on_row    = supp_tap,
    .row_icon  = supp_icon,
};

static const char *const clu_group_name[CLG_N] = {
    "Vehicles", "Network", "Bluetooth", "NIC groups", "Suppressed", "Privacy",
    "Environments",
};

static uint8_t clu_group_rows_of(uint8_t g)
{
    switch (g) {
    case CLG_NIC:        return clu_nic_count();
    case CLG_SUPPRESSED: return clu_supp_count();
    case CLG_PRIVACY:    return sc_privacy_flagged_devices();
    case CLG_ENV:        return sc_env_cluster_count();
    default:             return clu_group_count(g);
    }
}

static uint8_t clu_home_rows(void) { return CLG_N; }

static void clu_home_row_text(uint8_t idx, char *buf, uint8_t len,
                              uint16_t *colour)
{
    uint8_t n = clu_group_rows_of(idx);
    snprintf(buf, len, "%s %u", clu_group_name[idx], (unsigned)n);
    *colour = n ? UI_THEME_INK : UI_THEME_MUTED;
}

static sc_icon_id_t clu_home_icon(uint8_t idx)
{
    switch (idx) {
    case CLG_VEHICLE:    return SC_IC_CAR;
    case CLG_NETWORK:    return SC_IC_WIFI;
    case CLG_BLUETOOTH:  return SC_IC_BLE;
    case CLG_NIC:        return SC_IC_NIC;
    case CLG_SUPPRESSED: return SC_IC_TABS;
    case CLG_ENV:        return SC_IC_HOME;
    default:             return SC_IC_PRIVACY;
    }
}

static const sc_page_t *clu_home_tap(uint8_t idx)
{
    switch (idx) {
    case CLG_NIC:        return &page_nic;
    case CLG_SUPPRESSED: return &page_suppressed;
    case CLG_PRIVACY:    return sc_privacy_page();
    case CLG_ENV:        return sc_env_cluster_page();
    default:

        s_clu_group = idx;
        page_clusters.title = clu_group_name[idx];
        return &page_clusters;
    }
}

static const sc_page_t page_clusters_home = {
    .title     = "CLUSTERS",
    .row_count = clu_home_rows,
    .row_text  = clu_home_row_text,
    .on_row    = clu_home_tap,
    .row_icon  = clu_home_icon,
};

static int ble_filtered_idx(bool (*match)(const ble_device_t *), uint8_t row)
{
    sc_view_data_t d = sc_adv_view_data();
    if (!d.ble) return -1;

    uint8_t seen = 0;
    for (uint16_t i = 0; i < d.ble->count; i++) {
        if (!match(&d.ble->devices[i])) continue;
        if (seen == row) return (int)i;
        seen++;
    }
    return -1;
}

static uint8_t ble_filtered_count(bool (*match)(const ble_device_t *))
{
    sc_view_data_t d = sc_adv_view_data();
    if (!d.ble) return 0;

    uint16_t n = 0;
    for (uint16_t i = 0; i < d.ble->count; i++)
        if (match(&d.ble->devices[i])) n++;
    return (n > 255) ? 255 : (uint8_t)n;
}

static bool is_tracker(const ble_device_t *b)
{
    return capture_tracker_kind(b) != NULL;
}

static uint8_t trackers_rows(void) { return ble_filtered_count(is_tracker); }

static void trackers_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    int i = ble_filtered_idx(is_tracker, idx);
    if (i < 0) return;

    sc_view_data_t d = sc_adv_view_data();
    const ble_device_t *b = &d.ble->devices[i];
    const char *kind = capture_tracker_kind(b);

    const char *what = !kind                                     ? "?"
                     : strcmp(kind, "find_my_other") == 0        ? "FindMy sep"
                     : strcmp(kind, "find_my_maintained") == 0   ? "FindMy own"
                     : kind;

    const char *nm = b->name[0] ? b->name : (b->vendor[0] ? b->vendor : "");
    snprintf(buf, len, "%-11s%4d %s", what, (int)b->rssi, nm);

    *colour = (kind && strcmp(kind, "find_my_other") == 0) ? COLOR_CAUTION
            : (kind && strcmp(kind, "find_my_maintained") == 0) ? UI_THEME_MUTED
                                                                : UI_THEME_INK;
}

static const sc_page_t *trackers_tap(uint8_t idx)
{
    int i = ble_filtered_idx(is_tracker, idx);
    if (i < 0) return NULL;
    s_dev_idx = (uint8_t)i;
    return &page_ble_detail;
}

static const sc_page_t page_trackers = {
    .title     = "TRACKERS",
    .row_count = trackers_rows,
    .row_text  = trackers_row_text,
    .on_row    = trackers_tap,
};

static bool is_drone(const ble_device_t *b)
{
    return b->drone.id[0] != '\0';
}

static uint8_t drones_rows(void) { return ble_filtered_count(is_drone); }

static void drones_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    int i = ble_filtered_idx(is_drone, idx);
    if (i < 0) return;

    sc_view_data_t d = sc_adv_view_data();
    const ble_device_t *b = &d.ble->devices[i];

    snprintf(buf, len, "%4d %s", (int)b->rssi, b->drone.id);
    *colour = COLOR_CAUTION;
}

static uint8_t s_drone_idx;

static void drone_detail_render(uint8_t page)
{
    (void)page;
    sc_view_data_t d = sc_adv_view_data();

    if (!d.ble || s_drone_idx >= d.ble->count ||
        !d.ble->devices[s_drone_idx].drone.id[0]) {
        display_draw_string(4, 30, "Gone since the last scan.",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    const ble_device_t *b = &d.ble->devices[s_drone_idx];
    const drone_rid_t  *r = &b->drone;
    char buf[32];
    int  y = 24;

    display_draw_string(4, y, r->id, UI_THEME_TITLE, UI_THEME_BG, 1); y += 12;

    snprintf(buf, sizeof(buf), "%.14s  %.10s",
             drone_ua_type_label(r->ua_type), drone_rid_bearer_label(r->bearer));
    display_draw_string(UI_WIN_X, y, buf, UI_THEME_INK, UI_THEME_BG, 1); y += 10;

    snprintf(buf, sizeof(buf), "%d dBm", (int)b->rssi);
    display_draw_string(UI_WIN_X, y, buf, UI_THEME_INK, UI_THEME_BG, 1); y += 10;

    if (r->has_op_loc) {
        int sep = drone_op_separation_m(r);
        if (sep >= 0) snprintf(buf, sizeof(buf), "pilot ~%d m away", sep);
        else          snprintf(buf, sizeof(buf), "pilot located");
        display_draw_string(UI_WIN_X, y, buf, UI_THEME_CAUTION, UI_THEME_BG, 1);
    } else {
        display_draw_string(4, y, "no pilot location",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
    }
    y += 10;

    if (r->op_id[0]) {
        snprintf(buf, sizeof(buf), "op %.20s", r->op_id);
        display_draw_string(UI_WIN_X, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1); y += 10;
    }
    if (r->self_id[0]) {
        snprintf(buf, sizeof(buf), "%.23s", r->self_id);
        display_draw_string(UI_WIN_X, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1);
    }
}

static const sc_page_t page_drone_detail = {
    .title         = "DRONE",
    .render_custom = drone_detail_render,
};

static const sc_page_t *drones_tap(uint8_t idx)
{
    int i = ble_filtered_idx(is_drone, idx);
    if (i < 0) return NULL;
    s_drone_idx = (uint8_t)i;
    return &page_drone_detail;
}

static const sc_page_t page_drones = {
    .title     = "DRONES",
    .row_count = drones_rows,
    .row_text  = drones_row_text,
    .on_row    = drones_tap,
};

static uint8_t walks_rows(void) { return 8; }

static void walks_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    pup_walk_summary_t w;
    bool live = virtual_pup_walk_is_active();
    if (live) virtual_pup_walk_get_current(&w);
    else      virtual_pup_walk_get_last(&w);

    *colour = UI_THEME_MUTED;

    switch (idx) {
    case 0:

        snprintf(buf, len, "%s walk #%u", live ? "Running:" : "Last:",
                 (unsigned)w.walk_id);
        *colour = live ? COLOR_SAFE : UI_THEME_TITLE;
        break;
    case 1:
        snprintf(buf, len, "Duration     %u s", (unsigned)w.duration_sec);
        break;
    case 2:
        snprintf(buf, len, "Wi-Fi        %u BSSID", (unsigned)w.wifi_unique_bssid);
        *colour = UI_THEME_INK;
        break;
    case 3:
        snprintf(buf, len, "             %u SSID", (unsigned)w.wifi_unique_ssid);
        break;
    case 4:
        snprintf(buf, len, "Bluetooth    %u", (unsigned)w.ble_unique_devices);
        *colour = UI_THEME_INK;
        break;
    case 5:
        snprintf(buf, len, "Threats      %u", (unsigned)w.threat_events);
        if (w.threat_events) *colour = UI_THEME_CAUTION;
        break;
    case 6:
        snprintf(buf, len, "Sweeps       %u wifi %u ble",
                 (unsigned)w.wifi_sweeps, (unsigned)w.ble_windows);
        break;
    case 7:

        snprintf(buf, len, "Not kept     %u wifi %u ble",
                 (unsigned)w.dropped_wifi, (unsigned)w.dropped_ble);
        if (w.dropped_wifi || w.dropped_ble) *colour = UI_THEME_CAUTION;
        break;
    default: break;
    }
}

static const sc_page_t page_walks = {
    .title     = "WALKS",
    .row_count = walks_rows,
    .row_text  = walks_row_text,

};

#define SD_ROWS_MAX  32

typedef struct {
    char     id[SD_SESSION_ID_MAX];
    char     kind[12];
    uint64_t bytes;
    uint32_t records;
    uint32_t boot;
    uint64_t open_us;
    bool     current;
    bool     has_meta;
} sd_entry_t;

static EXT_RAM_BSS_ATTR sd_entry_t s_sd[SD_ROWS_MAX];
static uint8_t    s_sd_n;
static uint8_t    s_sd_shown;
static uint8_t    s_sd_map[SD_ROWS_MAX];
static uint8_t    s_sd_sel;
static bool       s_sd_dirty = true;

static char       s_sd_meta[768];

static const char *const SD_FILTERS[] = { "", "walk", "scan", "learn_env" };
static const char *const SD_FILTER_LABEL[] = { "All", "Walks", "Scans", "Environments" };
#define SD_FILTER_N  4
static uint8_t s_sd_filter;

void sc_adv_sd_invalidate(void) { s_sd_dirty = true; }

static uint64_t json_u64(const char *json, const char *key, uint64_t def)
{
    char pat[32];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (n <= 0 || n >= (int)sizeof(pat)) return def;

    const char *p = strstr(json, pat);
    if (!p) return def;
    p += n;
    while (*p == ' ') p++;
    if (*p < '0' || *p > '9') return def;

    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') v = v * 10 + (uint64_t)(*p++ - '0');
    return v;
}

static uint32_t json_u32(const char *json, const char *key, uint32_t def)
{
    return (uint32_t)json_u64(json, key, def);
}

static bool json_bool(const char *json, const char *key, bool def)
{
    char pat[32];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (n <= 0 || n >= (int)sizeof(pat)) return def;

    const char *p = strstr(json, pat);
    if (!p) return def;
    p += n;
    while (*p == ' ') p++;

    if (strncmp(p, "true", 4) == 0)  return true;
    if (strncmp(p, "false", 5) == 0) return false;
    return def;
}

static void json_str(const char *json, const char *key, char *out, size_t outsz)
{
    out[0] = 0;

    char pat[32];
    int n = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    if (n <= 0 || n >= (int)sizeof(pat)) return;

    const char *p = strstr(json, pat);
    if (!p) return;
    p += n;

    size_t i = 0;
    while (*p && *p != '"' && i + 1 < outsz) out[i++] = *p++;
    out[i] = 0;
}

static void sd_sort_newest_first(void)
{
    for (uint8_t i = 1; i < s_sd_n; i++) {
        sd_entry_t key = s_sd[i];
        int j = (int)i - 1;
        while (j >= 0 &&
               (s_sd[j].boot < key.boot ||
                (s_sd[j].boot == key.boot && s_sd[j].open_us < key.open_us))) {
            s_sd[j + 1] = s_sd[j];
            j--;
        }
        s_sd[j + 1] = key;
    }
}

static void sd_rebuild(void)
{
    sd_session_row_t raw[SD_ROWS_MAX];
    size_t n = sd_store_list_sessions(raw, SD_ROWS_MAX);

    s_sd_n = 0;
    for (size_t i = 0; i < n && s_sd_n < SD_ROWS_MAX; i++) {
        sd_entry_t *e = &s_sd[s_sd_n];
        memset(e, 0, sizeof(*e));
        strlcpy(e->id, raw[i].id, sizeof(e->id));
        e->bytes   = raw[i].bytes;
        e->current = raw[i].current;

        if (strncmp(e->id, "boot", 4) == 0)
            e->boot = (uint32_t)strtoul(e->id + 4, NULL, 10);

        char meta[320];
        size_t got = sd_store_read_meta(e->id, meta, sizeof(meta));
        if (got) {
            e->has_meta = true;
            json_str(meta, "kind", e->kind, sizeof(e->kind));
            e->open_us  = json_u64(meta, "open_us", 0);
            e->records  = json_u32(meta, "records", 0);
        }
        s_sd_n++;
    }

    sd_sort_newest_first();

    s_sd_shown = 0;
    const char *want = SD_FILTERS[s_sd_filter];
    for (uint8_t i = 0; i < s_sd_n; i++) {
        if (want[0] && strcmp(s_sd[i].kind, want) != 0) continue;
        s_sd_map[s_sd_shown++] = i;
    }

    s_sd_dirty = false;
}

static const char *sd_kind_label(const sd_entry_t *e)
{
    if (!e->has_meta)                       return "?   ";
    if (strcmp(e->kind, "walk") == 0)       return "walk";
    if (strcmp(e->kind, "learn_env") == 0)  return "env ";
    return "scan";
}

static uint8_t wipe_rows(void) { return 3; }

static void wipe_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (idx == 0) {

        snprintf(buf, len, "Delete %u saved sessions", (unsigned)s_sd_n);
        *colour = COLOR_DANGER;
    } else if (idx == 1) {
        snprintf(buf, len, "Cancel  (or press Back)");
        *colour = UI_THEME_MUTED;
    } else {
        snprintf(buf, len, "Keeps the one recording");
        *colour = UI_THEME_MUTED;
    }
}

uint32_t sd_clear_archived(void)
{

    static EXT_RAM_BSS_ATTR sd_session_row_t raw[SD_ROWS_MAX];
    uint32_t killed = 0;

    for (;;) {
        size_t   n = sd_store_list_sessions(raw, SD_ROWS_MAX);
        uint32_t this_round = 0;

        for (size_t i = 0; i < n; i++) {
            if (raw[i].current) continue;
            if (sd_store_delete_session(raw[i].id) == ESP_OK) {
                killed++;
                this_round++;
            }
        }
        if (!this_round) break;
    }
    return killed;
}

static const sc_page_t *wipe_tap(uint8_t idx)
{
    if (idx != 0) { sc_adv_back(); return NULL; }

    uint32_t deleted = sd_clear_archived();
    ESP_LOGW(TAG, "adv: SD clear -> %u sessions deleted", (unsigned)deleted);

    s_sd_dirty   = true;
    s_sd_meta[0] = 0;
    sc_adv_back();
    return NULL;
}

static const sc_page_t page_sd_wipe = {
    .title     = "CLEAR CARD",
    .row_count = wipe_rows,
    .row_text  = wipe_row_text,
    .on_row    = wipe_tap,
};

static const sd_entry_t *sd_current(void)
{
    return (s_sd_sel < s_sd_n) ? &s_sd[s_sd_sel] : NULL;
}

#define SD_DETAIL_STATS  7

static uint8_t sd_detail_rows(void) { return SD_DETAIL_STATS + 3; }

static void sd_detail_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const sd_entry_t *e = sd_current();
    if (!e) { snprintf(buf, len, "Session gone."); *colour = UI_THEME_MUTED; return; }

    if (idx < SD_DETAIL_STATS && !s_sd_meta[0])
        sd_store_read_meta(e->id, s_sd_meta, sizeof(s_sd_meta));

    *colour = UI_THEME_INK;

    switch (idx) {
    case 0:
        snprintf(buf, len, "%s %s", sd_kind_label(e), e->id);
        *colour = UI_THEME_TITLE;
        break;
    case 1:
        snprintf(buf, len, "%llu KB   %u rec%s",
                 (unsigned long long)(e->bytes / 1024), (unsigned)e->records,
                 e->current ? "  (writing)" : "");
        *colour = UI_THEME_MUTED;
        break;
    case 2:
        if (!e->has_meta) { snprintf(buf, len, "No sidecar (interrupted?)");
                            *colour = UI_THEME_MUTED; break; }
        snprintf(buf, len, "Wi-Fi   %u",
                 (unsigned)json_u32(s_sd_meta, "wifi_aps", 0));
        break;
    case 3:
        snprintf(buf, len, "BLE     %u",
                 (unsigned)json_u32(s_sd_meta, "ble_devices", 0));
        break;
    case 4:
        snprintf(buf, len, "Scans   %u",
                 (unsigned)json_u32(s_sd_meta, "scans", 0));
        *colour = UI_THEME_MUTED;
        break;
    case 5: {
        uint32_t worst = json_u32(s_sd_meta, "worst_threat", 0);
        static const char *const tier[] = { "none", "low", "medium", "high" };
        snprintf(buf, len, "Worst   %s", tier[worst < 4 ? worst : 0]);
        *colour = (worst >= THREAT_MEDIUM) ? COLOR_CAUTION : UI_THEME_MUTED;
        break;
    }
    case 6: {

        if (e->current) {
            snprintf(buf, len, "Ended   still recording");
            *colour = UI_THEME_MUTED;
        } else if (!e->has_meta) {
            snprintf(buf, len, "Ended   unknown");
            *colour = UI_THEME_MUTED;
        } else if (json_bool(s_sd_meta, "complete", false)) {
            char why[24];
            json_str(s_sd_meta, "end_reason", why, sizeof(why));
            snprintf(buf, len, "Ended   %s", why[0] ? why : "cleanly");
            *colour = UI_THEME_MUTED;
        } else {

            snprintf(buf, len, "Ended   interrupted");
            *colour = COLOR_CAUTION;
        }
        break;
    }
    case SD_DETAIL_STATS + 0:
        snprintf(buf, len, "Load this session");   *colour = UI_THEME_OK;      break;
    case SD_DETAIL_STATS + 1:
        snprintf(buf, len, "Compare with...");     *colour = UI_THEME_OK;      break;
    case SD_DETAIL_STATS + 2:
        snprintf(buf, len, "Delete session");      *colour = UI_THEME_AVOID;  break;
    default: break;
    }
}

static uint8_t del_rows(void) { return 2; }

static void del_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const sd_entry_t *e = sd_current();
    if (idx == 0) {
        snprintf(buf, len, "Delete %s", e ? e->id : "?");
        *colour = COLOR_DANGER;
    } else {
        snprintf(buf, len, "Cancel  (or press Back)");
        *colour = UI_THEME_MUTED;
    }
}

static const sc_page_t *del_tap(uint8_t idx)
{
    const sd_entry_t *e = sd_current();
    if (idx != 0 || !e) { sc_adv_back(); return NULL; }

    esp_err_t err = sd_store_delete_session(e->id);
    ESP_LOGW(TAG, "adv: delete %s -> %s", e->id, esp_err_to_name(err));

    s_sd_dirty = true;
    s_sd_meta[0] = 0;

    sc_adv_back();
    sc_adv_back();
    return NULL;
}

static const sc_page_t page_sd_delete = {
    .title     = "DELETE",
    .row_count = del_rows,
    .row_text  = del_row_text,
    .on_row    = del_tap,
};

static void playback_render(uint8_t page)
{
    (void)page;
    const char *id = sc_adv_playback_id();
    int y = 24;

    if (!id) {
        display_draw_string(4, y, "Nothing loaded.", UI_THEME_MUTED,
                            UI_THEME_BG, 1);
        return;
    }

    sc_view_data_t d = sc_adv_view_data();
    uint16_t ble_n = d.ble ? d.ble->count : 0;
    char buf[32];

    display_draw_string(4, y, "Now showing", UI_THEME_MUTED, UI_THEME_BG, 1);
    y += 11;
    snprintf(buf, sizeof(buf), "%.26s", id);
    display_draw_string(UI_WIN_X, y, buf, UI_THEME_TITLE, UI_THEME_BG, 1);
    y += 14;

    const replay_stats_t *st = sc_adv_playback_stats();

    if (!d.score_count && !ble_n) {

        display_draw_string(4, y, "No devices in it.",
                            UI_THEME_CAUTION, UI_THEME_BG, 1);
        y += 11;
        if (st && st->records)
            snprintf(buf, sizeof(buf), "%lu records, no devices",
                     (unsigned long)st->records);
        else
            snprintf(buf, sizeof(buf), "Nothing could be read.");
        display_draw_string(UI_WIN_X, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    snprintf(buf, sizeof(buf), "%u networks%s", (unsigned)d.score_count,
             (st && st->wifi_full) ? "  (capped)" : "");
    display_draw_string(UI_WIN_X, y, buf, UI_THEME_INK, UI_THEME_BG, 1);
    y += 11;
    snprintf(buf, sizeof(buf), "%u Bluetooth%s", (unsigned)ble_n,
             (st && st->ble_full) ? "  (capped)" : "");
    display_draw_string(UI_WIN_X, y, buf, UI_THEME_INK, UI_THEME_BG, 1);
    y += 11;

    if (st) {
        snprintf(buf, sizeof(buf), "from %u scan%s, %lu records",
                 (unsigned)st->scans, st->scans == 1 ? "" : "s",
                 (unsigned long)st->records);
        display_draw_string(UI_WIN_X, y, buf, UI_THEME_MUTED, UI_THEME_BG, 1);
    }
    y += 14;
    display_draw_string(4, y, "Open any section.", UI_THEME_MUTED,
                        UI_THEME_BG, 1);
}

static const sc_page_t page_playback = {
    .title         = "REPLAY",
    .render_custom = playback_render,
};

static char s_cmp_a[SD_SESSION_ID_MAX];
static char s_cmp_b[SD_SESSION_ID_MAX];
static uint8_t s_cmp_which;

static uint8_t cmp_pick_rows(void)
{
    if (s_sd_dirty) sd_rebuild();
    uint8_t n = 0;
    for (uint8_t i = 0; i < s_sd_shown; i++)
        if (strcmp(s_sd[s_sd_map[i]].id, s_cmp_a) != 0) n++;
    return n;
}

static int cmp_pick_idx(uint8_t n)
{
    for (uint8_t i = 0; i < s_sd_shown; i++) {
        if (strcmp(s_sd[s_sd_map[i]].id, s_cmp_a) == 0) continue;
        if (n-- == 0) return s_sd_map[i];
    }
    return -1;
}

static void cmp_pick_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (s_sd_dirty) sd_rebuild();
    int e = cmp_pick_idx(idx);
    if (e < 0) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }
    snprintf(buf, len, "%s %s", sd_kind_label(&s_sd[e]), s_sd[e].id);
    *colour = s_sd[e].current ? UI_THEME_MUTED : UI_THEME_INK;
}

static sc_icon_id_t cmp_pick_icon(uint8_t idx) { (void)idx; return SC_IC_FILE; }

static uint8_t cmp_list_rows(void) { return (uint8_t)sc_compare_count_of(s_cmp_which); }

static void cmp_list_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const sc_cmp_dev_t *d = sc_compare_nth_of(s_cmp_which, idx);
    if (!d) { snprintf(buf, len, "-"); *colour = UI_THEME_DEAD; return; }

    if (d->label[0])
        snprintf(buf, len, "%s", d->label);
    else
        snprintf(buf, len, "%02X:%02X:%02X:%02X:%02X:%02X",
                 d->mac[0], d->mac[1], d->mac[2],
                 d->mac[3], d->mac[4], d->mac[5]);
    *colour = UI_THEME_INK;
}

static sc_icon_id_t cmp_list_icon(uint8_t idx)
{
    const sc_cmp_dev_t *d = sc_compare_nth_of(s_cmp_which, idx);
    if (!d) return SC_ICON_COUNT;
    return (d->kind == SC_CMP_BLE) ? SC_IC_BLE : SC_IC_WIFI;
}

static const char *cmp_list_title(void)
{
    return s_cmp_which == 0 ? "IN BOTH"
         : s_cmp_which == 1 ? "ONLY IN FIRST"
                            : "ONLY IN SECOND";
}

static sc_page_t page_cmp_list = {
    .title     = "IN BOTH",
    .row_count = cmp_list_rows,
    .row_text  = cmp_list_row_text,
    .row_icon  = cmp_list_icon,
};

enum { CR_A = 0, CR_B, CR_BOTH, CR_ONLY_A, CR_ONLY_B, CR_NOTE, CR_N };

static uint8_t cmp_rows(void) { return CR_N; }

static void cmp_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    sc_cmp_stats_t st;
    sc_compare_stats(&st);

    switch (idx) {
    case CR_A:
        snprintf(buf, len, "A %.16s", s_cmp_a);
        *colour = UI_THEME_MUTED;
        return;
    case CR_B:
        snprintf(buf, len, "B %.16s", s_cmp_b);
        *colour = UI_THEME_MUTED;
        return;
    case CR_BOTH:
        snprintf(buf, len, "In both: %u", (unsigned)st.both);
        *colour = st.both ? UI_THEME_TITLE : UI_THEME_DEAD;
        return;
    case CR_ONLY_A:
        snprintf(buf, len, "Only in A: %u", (unsigned)st.only_a);
        *colour = st.only_a ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    case CR_ONLY_B:
        snprintf(buf, len, "Only in B: %u", (unsigned)st.only_b);
        *colour = st.only_b ? UI_THEME_INK : UI_THEME_DEAD;
        return;
    default:

        if (st.a_capped || st.b_capped || st.a_short || st.b_short)
            snprintf(buf, len, "Partial - read this");
        else
            snprintf(buf, len, "What this compares");
        *colour = (st.a_capped || st.b_capped || st.a_short || st.b_short)
                    ? UI_THEME_CAUTION : UI_THEME_MUTED;
        return;
    }
}

static sc_icon_id_t cmp_icon(uint8_t idx)
{
    switch (idx) {
    case CR_A: case CR_B: return SC_IC_FILE;
    case CR_BOTH:         return SC_IC_CHAIN;
    case CR_NOTE:         return SC_IC_ALERT;
    default:              return SC_IC_SCAN;
    }
}

static char s_cmp_cap[160];

static uint8_t cmp_note_paras(const sc_para_t **out)
{
    static sc_para_t pa[5];
    sc_cmp_stats_t st;
    sc_compare_stats(&st);
    uint8_t n = 0;

    pa[n].text = "Devices are matched by address. For networks that is exact - "
                 "a BSSID does not change - so the shared count is a real "
                 "statement about the place.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "Phones are weaker. One that randomized its address between "
                 "the two sessions appears in each as a different device and "
                 "adds nothing to the shared count, so a low overlap of "
                 "phones is expected and is not a finding.";
    pa[n].colour = UI_THEME_MUTED; n++;

    pa[n].text = "The device ledger, which does follow a phone across its "
                 "address changes, only sees scans this firmware watched "
                 "live. A stored session is replayed rather than re-analysed, "
                 "so it cannot help here.";
    pa[n].colour = UI_THEME_MUTED; n++;

    if (st.a_capped || st.b_capped || st.a_short || st.b_short) {
        snprintf(s_cmp_cap, sizeof(s_cmp_cap),
                 "PARTIAL: %s%s%s. Counts describe what was read, not what "
                 "the card holds.",
                 (st.a_capped || st.b_capped) ? "more devices than this screen holds" : "",
                 ((st.a_capped || st.b_capped) && (st.a_short || st.b_short)) ? ", and " : "",
                 (st.a_short || st.b_short) ? "a session was longer than the replay arrays" : "");
        pa[n].text = s_cmp_cap;
        pa[n].colour = UI_THEME_CAUTION; n++;
    }

    *out = pa;
    return n;
}

static const sc_page_t page_cmp_note = {
    .title = "WHAT THIS COMPARES",
    .paras = cmp_note_paras,
};

static const sc_page_t *cmp_tap(uint8_t idx)
{
    switch (idx) {
    case CR_BOTH:   s_cmp_which = 0; break;
    case CR_ONLY_A: s_cmp_which = 1; break;
    case CR_ONLY_B: s_cmp_which = 2; break;
    case CR_NOTE:   return &page_cmp_note;
    default:        return NULL;
    }
    if (!sc_compare_count_of(s_cmp_which)) return NULL;
    page_cmp_list.title = cmp_list_title();
    return &page_cmp_list;
}

static const sc_page_t page_cmp_result = {
    .title     = "COMPARE",
    .row_count = cmp_rows,
    .row_text  = cmp_row_text,
    .row_icon  = cmp_icon,
    .on_row    = cmp_tap,
};

static uint8_t cmp_fail_paras(const sc_para_t **out)
{
    static sc_para_t pa[1];
    pa[0].text   = "That session could not be read.";
    pa[0].colour = UI_THEME_CAUTION;
    *out = pa;
    return 1;
}

static const sc_page_t page_cmp_fail = { .title = "COMPARE", .paras = cmp_fail_paras };

static const sc_page_t *cmp_pick_tap(uint8_t idx)
{
    int e = cmp_pick_idx(idx);
    if (e < 0) return NULL;
    snprintf(s_cmp_b, sizeof(s_cmp_b), "%s", s_sd[e].id);
    if (sc_adv_compare_run(s_cmp_a, s_cmp_b) != ESP_OK) return &page_cmp_fail;
    return &page_cmp_result;
}

static const sc_page_t page_cmp_pick = {
    .title     = "COMPARE WITH",
    .row_count = cmp_pick_rows,
    .row_text  = cmp_pick_row_text,
    .row_icon  = cmp_pick_icon,
    .on_row    = cmp_pick_tap,
};

static const sc_page_t *sd_detail_tap(uint8_t idx)
{

    switch (idx) {
    case SD_DETAIL_STATS + 0: {
        const sd_entry_t *e = sd_current();
        if (!e) return NULL;
        if (sc_adv_playback_load(e->id) != ESP_OK) return NULL;
        return &page_playback;
    }
    case SD_DETAIL_STATS + 1: {
        const sd_entry_t *e = sd_current();
        if (!e) return NULL;
        snprintf(s_cmp_a, sizeof(s_cmp_a), "%s", e->id);
        return &page_cmp_pick;
    }
    case SD_DETAIL_STATS + 2:
        return &page_sd_delete;
    default: return NULL;
    }
}

static const sc_page_t page_sd_detail = {
    .title     = "SESSION",
    .row_count = sd_detail_rows,
    .row_text  = sd_detail_row_text,
    .on_row    = sd_detail_tap,
};

#define SD_FIXED_ROWS  3

static uint8_t sd_rows(void)
{
    if (s_sd_dirty) sd_rebuild();
    return (uint8_t)(SD_FIXED_ROWS + s_sd_shown);
}

static void sd_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (idx == 0) {
        sd_store_stats_t st;
        sd_store_get_stats(&st);

        if (!st.card_present)          { snprintf(buf, len, "No card");
                                         *colour = UI_THEME_MUTED; }
        else if (st.card_unreadable)   { snprintf(buf, len, "Card unreadable (exFAT?)");
                                         *colour = COLOR_CAUTION; }
        else if (!st.mounted)          { snprintf(buf, len, "Card not mounted");
                                         *colour = COLOR_CAUTION; }
        else if (st.full)              { snprintf(buf, len, "Card full - store paused");
                                         *colour = COLOR_DANGER; }
        else {

            unsigned long long mb = st.free_bytes / (1024ULL * 1024ULL);
            if (mb >= 1024)
                snprintf(buf, len, "Card OK  %llu.%llu GB free",
                         mb / 1024, ((mb % 1024) * 10) / 1024);
            else
                snprintf(buf, len, "Card OK  %llu MB free", mb);
            *colour = st.write_errors ? COLOR_CAUTION : COLOR_SAFE;
        }
        return;
    }

    if (idx == 1) {
        snprintf(buf, len, "Show: %s  (%u)",
                 SD_FILTER_LABEL[s_sd_filter], (unsigned)s_sd_shown);
        *colour = s_sd_filter ? COLOR_OK : UI_THEME_MUTED;
        return;
    }

    if (idx == 2) {
        snprintf(buf, len, "Clear card...");
        *colour = s_sd_n ? COLOR_CAUTION : UI_THEME_MUTED;
        return;
    }

    uint8_t f = (uint8_t)(idx - SD_FIXED_ROWS);
    if (f >= s_sd_shown) return;
    const sd_entry_t *e = &s_sd[s_sd_map[f]];

    snprintf(buf, len, "%s %s %lluK", e->current ? "*" : " ",
             sd_kind_label(e), (unsigned long long)(e->bytes / 1024));
    *colour = e->current                        ? COLOR_SAFE
            : (strcmp(e->kind, "walk") == 0)    ? UI_THEME_WIFI
                                                : UI_THEME_INK;
}

static const sc_page_t *sd_tap(uint8_t idx)
{
    if (idx == 0) return NULL;

    if (idx == 1) {
        s_sd_filter = (uint8_t)((s_sd_filter + 1) % SD_FILTER_N);
        s_sd_dirty  = true;
        return NULL;
    }

    if (idx == 2) return s_sd_n ? &page_sd_wipe : NULL;

    uint8_t f = (uint8_t)(idx - SD_FIXED_ROWS);
    if (f >= s_sd_shown) return NULL;
    s_sd_sel     = s_sd_map[f];
    s_sd_meta[0] = 0;
    return &page_sd_detail;
}

static const sc_page_t page_sd = {
    .title     = "SD CARD",
    .row_count = sd_rows,
    .row_text  = sd_row_text,
    .on_row    = sd_tap,
};

static const sc_page_t *open_view_named(const char *title, const char *note)
{
    for (uint8_t i = 0; i < sc_view_count(); i++) {
        const sc_view_t *v = sc_view_get(i);
        if (v && v->title && strcmp(v->title, title) == 0) {
            s_open_view     = i;
            page_view.title = v->title;
            return &page_view;
        }
    }
    return open_todo(title, note);
}

static uint8_t canary_rows_n(void) { return 5; }

static void canary_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    const bool on   = canary_is_enabled();
    const bool auto_on = canary_auto_is_enabled();
    const bool live = canary_state() != CANARY_IDLE;

    *colour = on ? UI_THEME_INK : UI_THEME_MUTED;

    switch (idx) {
    case 0:
        snprintf(buf, len, "Canary      %s", on ? "ARMED" : "off");

        *colour = on ? COLOR_CAUTION : UI_THEME_INK;
        break;
    case 1:

        snprintf(buf, len, "Auto-test   %s", auto_on ? "ON" : "off");
        *colour = !on ? UI_THEME_MUTED : auto_on ? COLOR_CAUTION : UI_THEME_INK;
        break;
    case 2:
        snprintf(buf, len, "Test a network");
        *colour = on ? COLOR_CAUTION : UI_THEME_MUTED;
        break;
    case 3:

        snprintf(buf, len, "What it does");
        *colour = UI_THEME_INK;
        break;
    default: {
        if (live) {
            snprintf(buf, len, "Now         running");
            *colour = COLOR_CAUTION;
            break;
        }
        canary_end_t e = canary_last_end();
        snprintf(buf, len, "Last        %s",
                 e == CANARY_END_NONE ? "never run" : canary_end_str(e));

        *colour = e == CANARY_END_NONE        ? UI_THEME_MUTED
                : e == CANARY_END_DONE        ? COLOR_SAFE
                : e == CANARY_END_JOIN_FAILED ? COLOR_DANGER
                : e == CANARY_END_WRONG_AP    ? COLOR_DANGER
                                              : COLOR_CAUTION;
        break;
    }
    }
}

static const sc_page_t page_canary_about;
static const sc_page_t page_canary_pick;

static const sc_page_t *canary_tap(uint8_t idx)
{
    switch (idx) {
    case 0:
        canary_set_enabled(!canary_is_enabled());
        return NULL;
    case 1:

        if (!canary_is_enabled()) return NULL;
        canary_auto_set_enabled(!canary_auto_is_enabled());
        return NULL;
    case 2:
        return &page_canary_pick;
    case 3:
        return &page_canary_about;
    default:

        return NULL;
    }
}

static const sc_page_t page_canary = {
    .title     = "CANARY",
    .row_count = canary_rows_n,
    .row_text  = canary_row_text,
    .on_row    = canary_tap,
};

static uint8_t canary_about_paras(const sc_para_t **out)
{

    static sc_para_t pa[8];
    uint8_t n = 0;

    pa[n].text = "SniffCheck normally only listens. The Canary is the one "
                 "exception: it joins a network, looks at what that network "
                 "does to a device on it, and leaves.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "It checks the things you cannot see from outside - whether "
                 "DNS is being rewritten, whether traffic is intercepted, "
                 "whether the certificate is what it claims to be.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "There are two switches. Canary is the gate: nothing "
                 "transmits until you arm it. Auto-test is what an armed "
                 "device is allowed to do on its own.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "With Auto-test ON it tests OPEN networks by itself. An open "
                 "network is the one anybody can join, so it is the one worth "
                 "knowing about before you do. Turn it off and the Canary only "
                 "goes where you point it.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "For a network with a password - your own, or a cafe's key "
                 "posted on the wall - you launch it yourself from that "
                 "network's page and enter the password. It is held in memory "
                 "for the test and erased afterwards.";
    pa[n].colour = UI_THEME_INK; n++;

    pa[n].text = "Scanning stops while a test runs. The device joins under a "
                 "random address and gives no name.";
    pa[n].colour = COLOR_CAUTION; n++;

    pa[n].text = "It will not join a protected network on its own, and it "
                 "never connects to anything else it sees.";
    pa[n].colour = UI_THEME_MUTED; n++;

    *out = pa;
    return n;
}

static const sc_page_t page_canary_about = {
    .title = "WHAT IT DOES",
    .paras = canary_about_paras,
};

static uint8_t canary_pick_rows(void)
{
    sc_view_data_t d = sc_adv_view_data();
    return (uint8_t)(d.score_count > 40 ? 40 : d.score_count);
}

static void canary_pick_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) { snprintf(buf, len, "-"); return; }
    const ap_score_t *ap = &d.scores[idx];

    canary_target_t t = {0};
    memcpy(t.bssid, ap->bssid, 6);
    t.authmode = (uint32_t)ap->auth;
    bool open = canary_target_is_open(&t);

    snprintf(buf, len, "%-14s %s", ap->ssid[0] ? ap->ssid : "<hidden>",
             open ? "open" : "pass");

    *colour = open ? UI_THEME_INK : UI_THEME_MUTED;
}

static const sc_page_t *canary_pick_tap(uint8_t idx)
{
    sc_view_data_t d = sc_adv_view_data();
    if (idx >= d.score_count) return NULL;
    memcpy(s_canary_bssid, d.scores[idx].bssid, 6);
    s_canary_has_pick = true;
    return &page_canary_consent;
}

static const sc_page_t page_canary_pick = {
    .title     = "TEST A NETWORK",
    .row_count = canary_pick_rows,
    .row_text  = canary_pick_row_text,
    .on_row    = canary_pick_tap,
};

#if SC_ON_PLATFORM
#include "wsc5_survey.h"
#include <stdarg.h>
#include "esp_attr.h"

static bool s_survey_failed;

static uint8_t survey_rows(void) { return 5; }

static void survey_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    static const char *const t[] = {
        "Start full survey",
        "SDR>Zigbee>WiFi/BT",
        "About 3 minutes, all passive",
        "Ends here, report opens",
        "Tap RESET to cancel",
    };
    if (idx == 0 && s_survey_failed) { snprintf(buf, len, "Couldn't start (slots?)"); *colour = UI_THEME_CAUTION; return; }
    snprintf(buf, len, "%s", t[idx < 5 ? idx : 0]);
    *colour = idx == 0 ? UI_THEME_TITLE : UI_THEME_MUTED;
}

static const sc_page_t *survey_tap(uint8_t idx)
{
    if (idx == 0) s_survey_failed = !wsc5_survey_start();
    return NULL;
}

static const sc_page_t page_survey = {
    .title     = "FULL SURVEY",
    .row_count = survey_rows,
    .row_text  = survey_row_text,
    .on_row    = survey_tap,
};

static uint8_t report_rows(void)
{
    unsigned n = wsc5_survey_rows();
    return (uint8_t)(n ? n : 1);
}

static void report_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (!wsc5_survey_rows()) { snprintf(buf, len, "No survey yet"); *colour = UI_THEME_MUTED; return; }
    uint16_t hint;
    snprintf(buf, len, "%s", wsc5_survey_row(idx, &hint));
    *colour = hint == 2 ? UI_THEME_TITLE : hint == 1 ? UI_THEME_MUTED : hint == 3 ? UI_THEME_CAUTION : UI_THEME_INK;
}

static const sc_page_t page_survey_report = {
    .title     = "SURVEY REPORT",
    .row_count = report_rows,
    .row_text  = report_row_text,
};

const sc_page_t *sc_adv_survey_report_page(void) { return &page_survey_report; }

static uint16_t hint_colour(uint16_t hint)
{
    return hint == 2 ? UI_THEME_TITLE : hint == 1 ? UI_THEME_MUTED : hint == 3 ? UI_THEME_CAUTION : UI_THEME_INK;
}

#include "wifi_mesh.h"

#define ML_MAX 72
#define ML_LEN 34
static EXT_RAM_BSS_ATTR char s_ml[ML_MAX][ML_LEN];
static uint8_t s_ml_hint[ML_MAX];
static int8_t  s_ml_sys[ML_MAX];
static uint8_t s_ml_n;
static uint8_t s_wm_sel;

static void ml_add(int8_t sys, uint8_t hint, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void ml_add(int8_t sys, uint8_t hint, const char *fmt, ...)
{
    if (s_ml_n >= ML_MAX) return;
    va_list ap; va_start(ap, fmt);
    vsnprintf(s_ml[s_ml_n], ML_LEN, fmt, ap);
    va_end(ap);
    s_ml_hint[s_ml_n] = hint;
    s_ml_sys[s_ml_n++] = sys;
}

static void wm_name(const wmesh_t *m, char *out, size_t n)
{
    if (m->ssid[0])         snprintf(out, n, "\"%.16s\"", m->ssid);
    else if (m->mesh_id[0]) snprintf(out, n, "mesh \"%.11s\"", m->mesh_id);
    else                    snprintf(out, n, "(hidden)");
}

static void mesh_list_build(void)
{
    s_ml_n = 0;
    ml_add(-1, 2, "WI-FI MESH");
    unsigned nw = wifi_mesh_count();
    if (!nw) ml_add(-1, 1, "  none in the last scan");
    for (unsigned i = 0; i < nw; i++) {
        const wmesh_t *m = wifi_mesh_at(i);
        char nm[24];
        wm_name(m, nm, sizeof(nm));
        ml_add((int8_t)i, m->level == WMESH_SYSTEM ? 1 : 0, "%s %u nodes", nm, m->n_nodes);
        ml_add((int8_t)i, 1, "  %s%s%s", wifi_mesh_level_name(m->level),
               m->vendor ? ", " : "", m->vendor ? m->vendor : "");
    }
    unsigned ns = wsc5_survey_sec_rows(WSC5_SV_MESH);
    if (!ns) {
        ml_add(-1, 2, "ZIGBEE / THREAD / BT MESH");
        ml_add(-1, 1, "  run Adv scan, Extra radios");
    }
    for (unsigned i = 0; i < ns; i++) {
        uint16_t hint;
        const char *t = wsc5_survey_sec_row(WSC5_SV_MESH, i, &hint);
        ml_add(-1, (uint8_t)hint, "%s", t);
    }
}

static uint8_t mesh_rows(void) { mesh_list_build(); return s_ml_n; }
static void mesh_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (idx >= s_ml_n) { buf[0] = 0; return; }
    snprintf(buf, len, "%s", s_ml[idx]);
    *colour = hint_colour(s_ml_hint[idx]);
}

static void wm_detail_build(void)
{
    s_ml_n = 0;
    const wmesh_t *m = wifi_mesh_at(s_wm_sel);
    if (!m) { ml_add(-1, 1, "Gone: scan again"); return; }
    char nm[24];
    wm_name(m, nm, sizeof(nm));
    ml_add(-1, 2, "%s", nm);
    ml_add(-1, 0, "%s", wifi_mesh_level_name(m->level));
    if (m->vendor) ml_add(-1, 0, "  %s", m->vendor);
    else           ml_add(-1, 1, "  vendor %02X:%02X:%02X", m->oui[0], m->oui[1], m->oui[2]);
    ml_add(-1, 0, "  %u nodes, %u networks", m->n_nodes, m->n_bss);
    ml_add(-1, 1, "  strongest %d dBm", m->rssi);
    if (m->mesh_id[0]) ml_add(-1, 0, "  mesh ID \"%.20s\"", m->mesh_id);
    if (m->profile)    ml_add(-1, 1, "  EasyMesh profile %u", m->profile);
    if (m->peerings != 0xFF) ml_add(-1, 1, "  %u mesh peers", m->peerings);

    ml_add(-1, 2, "WHY");
    if (m->evidence & WMESH_EV_MULTIAP)  ml_add(-1, 0, "  beacon has EasyMesh tag");
    if (m->evidence & WMESH_EV_BACKHAUL) ml_add(-1, 0, "  a node link is marked");
    if (m->evidence & WMESH_EV_80211S)   ml_add(-1, 0, "  802.11s mesh ID");
    if (m->evidence & WMESH_EV_NODES)    ml_add(-1, 0, "  %u boxes, one name", m->n_nodes);
    if (m->evidence & WMESH_EV_HIDDEN)   ml_add(-1, 0, "  hidden net beside named");
    if (m->evidence & WMESH_EV_FT)       ml_add(-1, 0, "  fast roaming (11r) on all");
    if (m->evidence & WMESH_EV_CHANNELS) ml_add(-1, 0, "  nodes on different ch");
    if (m->level == WMESH_SYSTEM) {
        ml_add(-1, 1, "  no sign of how they link:");
        ml_add(-1, 1, "  mesh or wired, can't tell");
    }

    for (unsigned k = 0; k < m->n_nodes; k++) {
        const wmesh_node_t *nd = &m->node[k];
        ml_add(-1, 2, "NODE %u  %d dBm", k + 1, nd->rssi);
        for (unsigned b = 0; b < nd->n_bss; b++) {
            const wmesh_bss_t *x = &nd->bss[b];
            ml_add(-1, x->role == WMESH_ROLE_CLIENTS ? 0 : 3, "  ch%u %s %d", x->ch,
                   wifi_mesh_role_name(x->role), x->rssi);
            ml_add(-1, 1, "  %02X:%02X:%02X:%02X:%02X:%02X", x->bssid[0], x->bssid[1],
                   x->bssid[2], x->bssid[3], x->bssid[4], x->bssid[5]);
            if (x->ssid[0] && strcmp(x->ssid, m->ssid)) ml_add(-1, 1, "  \"%.26s\"", x->ssid);
            if (x->multiap_ext) ml_add(-1, 1, "  EasyMesh flags %02X", x->multiap_ext);
        }
    }
}

static uint8_t wm_rows(void) { wm_detail_build(); return s_ml_n; }
static const sc_page_t page_wmesh = {
    .title = "WI-FI MESH", .row_count = wm_rows, .row_text = mesh_row_text,
};

static const sc_page_t *mesh_tap(uint8_t idx)
{
    if (idx >= s_ml_n || s_ml_sys[idx] < 0) return NULL;
    s_wm_sel = (uint8_t)s_ml_sys[idx];
    return &page_wmesh;
}

static const sc_page_t page_survey_mesh = {
    .title = "MESH NETWORKS", .row_count = mesh_rows, .row_text = mesh_row_text,
    .on_row = mesh_tap,
};

static uint8_t rf_rows(void) { unsigned n = wsc5_survey_sec_rows(WSC5_SV_RF); return (uint8_t)(n ? n : 1); }
static void rf_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (!wsc5_survey_sec_rows(WSC5_SV_RF)) { snprintf(buf, len, "No SDR pass yet"); *colour = UI_THEME_MUTED; return; }
    uint16_t hint;
    snprintf(buf, len, "%s", wsc5_survey_sec_row(WSC5_SV_RF, idx, &hint));
    *colour = hint_colour(hint);
}
static const sc_page_t page_survey_rf = {
    .title = "RF ENERGY (SDR)", .row_count = rf_rows, .row_text = rf_row_text,
};

const sc_page_t *sc_adv_survey_section_page(int sec)
{
    return sec == WSC5_SV_RF ? &page_survey_rf : &page_survey_mesh;
}
#endif

static const char *const TOOLS_ROWS[] = {

    "Walkthrough",
    "Channels", "Trackers", "Drones", "Self-test",
    "All data views",
#if SC_ON_PLATFORM
    "Full survey", "Survey report",
#endif
    "Canary",
};
#if SC_ON_PLATFORM
#define TOOLS_SURVEY  6
#define TOOLS_REPORT  7
#define TOOLS_CANARY  8
#else
#define TOOLS_CANARY  6
#endif
#define TOOLS_N  (sizeof(TOOLS_ROWS) / sizeof(TOOLS_ROWS[0]))

static uint8_t tools_rows(void) { return (uint8_t)TOOLS_N; }

static void tools_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    (void)colour;
    snprintf(buf, len, "%s", TOOLS_ROWS[idx < TOOLS_N ? idx : 0]);
}

static const sc_page_t *tools_tap(uint8_t idx)
{
    switch (idx) {
    case 0: return sc_tour_page();
    case 1: return open_view_named("CHANNELS", "Not built yet.");
    case 2: return &page_trackers;
    case 3: return &page_drones;

    case 4: return open_todo("SELF-TEST", "Console: run `selftest`.");

    case 5: return &page_tabs;

    case TOOLS_CANARY: return &page_canary;
#if SC_ON_PLATFORM
    case TOOLS_SURVEY: return &page_survey;
    case TOOLS_REPORT: return &page_survey_report;
#endif
    default: return NULL;
    }
}

static const sc_page_t page_tools = {
    .title     = "TOOLS",
    .row_count = tools_rows,
    .row_text  = tools_row_text,
    .on_row    = tools_tap,
};

static bool settings_adv_extras(void) { return sc_adv_mode_is_adv(); }

#define SET_FIXED_ROWS  10

static uint8_t settings_rows_n(void)
{
    return (uint8_t)(SET_FIXED_ROWS + (settings_adv_extras() ? 2 : 0));
}

static void settings_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    *colour = UI_THEME_INK;

    switch (idx) {
    case 0:
        snprintf(buf, len, "Mode        %s", sc_adv_mode_label());
        break;
    case 1:
        snprintf(buf, len, "Boot scan   %s", sc_adv_boot_scan_label());
        break;
    case 2:
        snprintf(buf, len, "Lights");
        break;
    case 3:

        snprintf(buf, len, "Summary blocks");
        break;
    case 4:

        snprintf(buf, len, "Environment %s",
                 env_learn_is_enabled() ? "on" : "off");
        *colour = env_learn_is_enabled() ? UI_THEME_INK : UI_THEME_DEAD;
        break;
    case 5:
        snprintf(buf, len, "Movement    %s",
                 sc_motion_is_manual() ? "set" : "auto");
        break;
    case 6:
        snprintf(buf, len, "Sleep screen %s", sc_adv_sleep_label());
        break;
    case 7:
        snprintf(buf, len, "Tour at boot %s", sc_adv_tour_boot_label());
        break;
    case 8:
        snprintf(buf, len, "Credits");
        *colour = UI_THEME_MUTED;
        break;
    case 9:
        snprintf(buf, len, "Time zone   %s", sc_adv_tz_label());
        break;
    case 10:
        snprintf(buf, len, "Auto AP     %s", sc_adv_auto_ap_label());
        break;
    case 11:

        snprintf(buf, len, "Launch AP");
        *colour = COLOR_OK;
        break;
    default: break;
    }
}

static const sc_page_t page_sum_cfg;
static const sc_page_t page_motion;

static const sc_page_t *settings_tap(uint8_t idx)
{
    switch (idx) {
    case 0: sc_adv_toggle_mode();      return NULL;
    case 1: sc_adv_toggle_boot_scan(); return NULL;
    case 2: return &page_theme;
    case 3: return &page_sum_cfg;
    case 4: env_learn_set_enabled(!env_learn_is_enabled()); return NULL;
    case 5: return &page_motion;
    case 6: sc_adv_toggle_sleep();     return NULL;
    case 7: sc_adv_toggle_tour_boot(); return NULL;
    case 8: sc_adv_open_credits();     return NULL;
    case 9: sc_adv_cycle_tz();         return NULL;
    case 10: sc_adv_toggle_auto_ap();  return NULL;
    case 11: sc_adv_open_launch_ap();  return NULL;
    default: return NULL;
    }
}

static const sc_page_t page_sum_reorder;

static uint8_t sum_reorder_rows(void) { return SUM_BLOCK_MAX + 1; }

static void sum_reorder_row_text(uint8_t idx, char *buf, uint8_t len,
                                 uint16_t *colour)
{
    if (idx == 0) {
        snprintf(buf, len, "Tap a block to move it up");
        *colour = UI_THEME_MUTED;
        return;
    }
    uint8_t pos = (uint8_t)(idx - 1);
    uint8_t b   = sc_summary_cfg_order_at(pos);
    const char *t = sc_summary_block_title(b);

    snprintf(buf, len, "%u  %s", (unsigned)(pos + 1), t ? t : "?");
    *colour = sc_summary_cfg_enabled(b) ? UI_THEME_INK : UI_THEME_DEAD;
}

static const sc_page_t *sum_reorder_tap(uint8_t idx)
{
    if (idx > 0) sc_summary_cfg_move_up((uint8_t)(idx - 1));
    return NULL;
}

static const sc_page_t page_sum_reorder = {
    .title     = "ORDER",
    .row_count = sum_reorder_rows,
    .row_text  = sum_reorder_row_text,
    .on_row    = sum_reorder_tap,
};

#define SUMCFG_ROW_ORDER  (SUM_BLOCK_MAX)
#define SUMCFG_ROW_RESET  (SUM_BLOCK_MAX + 1)

static uint8_t sum_cfg_rows(void) { return SUM_BLOCK_MAX + 2; }

static void sum_cfg_row_text(uint8_t idx, char *buf, uint8_t len,
                             uint16_t *colour)
{
    if (idx == SUMCFG_ROW_ORDER) {
        snprintf(buf, len, "Change the order");
        *colour = UI_THEME_INK;
        return;
    }
    if (idx == SUMCFG_ROW_RESET) {

        bool def = sc_summary_cfg_is_default();
        snprintf(buf, len, def ? "Reset to defaults" : "Reset to defaults *");
        *colour = def ? UI_THEME_DEAD : UI_THEME_CAUTION;
        return;
    }

    uint8_t b = sc_summary_cfg_order_at(idx);
    const char *t = sc_summary_block_title(b);
    bool on = sc_summary_cfg_enabled(b);
    snprintf(buf, len, "%-12s %s", t ? t : "?", on ? "on" : "off");
    *colour = on ? UI_THEME_INK : UI_THEME_DEAD;
}

static const sc_page_t *sum_cfg_tap(uint8_t idx)
{
    if (idx == SUMCFG_ROW_ORDER) return &page_sum_reorder;
    if (idx == SUMCFG_ROW_RESET) {
        if (!sc_summary_cfg_is_default()) sc_summary_cfg_reset();
        return NULL;
    }
    sc_summary_cfg_toggle(sc_summary_cfg_order_at(idx));
    return NULL;
}

static const sc_page_t page_sum_cfg = {
    .title     = "SUMMARY BLOCKS",
    .row_count = sum_cfg_rows,
    .row_text  = sum_cfg_row_text,
    .on_row    = sum_cfg_tap,
};

enum { MOT_AUTO = 0, MOT_STILL, MOT_WALK, MOT_DRIVE, MOT_N };

static const sc_motion_t MOT_VAL[MOT_N] = {
    SC_MOTION_UNKNOWN, SC_MOTION_STATIONARY, SC_MOTION_WALKING,
    SC_MOTION_DRIVING
};

static uint8_t motion_rows(void) { return MOT_N + 1; }

static void motion_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    if (idx == MOT_N) {

        snprintf(buf, len, "Measured: %s %u%%",
                 sc_motion_label(sc_motion_measured()),
                 (unsigned)sc_motion_retained_pct());
        *colour = UI_THEME_MUTED;
        return;
    }

    static const char *const NAME[MOT_N] = {
        "Work it out", "I am staying put", "I am on foot", "I am travelling"
    };
    bool chosen = (sc_motion_manual() == MOT_VAL[idx]);
    snprintf(buf, len, "%s%s", chosen ? "> " : "  ", NAME[idx]);
    *colour = chosen ? UI_THEME_INK : UI_THEME_MUTED;
}

static const sc_page_t *motion_tap(uint8_t idx)
{
    if (idx < MOT_N) sc_motion_set_manual(MOT_VAL[idx]);
    return NULL;
}

static const sc_page_t page_motion = {
    .title     = "MOVEMENT",
    .row_count = motion_rows,
    .row_text  = motion_row_text,
    .on_row    = motion_tap,
};

static const sc_page_t page_settings = {
    .title     = "SETTINGS",
    .row_count = settings_rows_n,
    .row_text  = settings_row_text,
    .on_row    = settings_tap,
};

static const char *const home_labels[] = {
    "Summary",
    "Wi-Fi",
    "Bluetooth",
    "Clusters",
    "Privacy",
    "Walks",
    "SD Card",
    "Tools",
    "Settings",
};

static uint8_t home_rows(void)
{
    return (uint8_t)(sizeof(home_labels) / sizeof(home_labels[0]));
}

static void home_row_text(uint8_t idx, char *buf, uint8_t len, uint16_t *colour)
{
    (void)colour;
    snprintf(buf, len, "%s", home_labels[idx]);
}

static const sc_page_t *home_tap(uint8_t idx)
{
    switch (idx) {
    case 0: return open_view_named("SUMMARY", "Not built yet.");
    case 1: return &page_wifi;
    case 2: return &page_ble;
    case 3: return &page_clusters_home;
    case 4: return sc_privacy_page();
    case 5: return &page_walks;
    case 6: sc_adv_sd_invalidate(); return &page_sd;
    case 7: return &page_tools;
    case 8: return &page_settings;
    default: return NULL;
    }
}

static const sc_icon_id_t home_icons[] = {
    SC_IC_HOME,
    SC_IC_WIFI,
    SC_IC_BLE,
    SC_IC_CHAIN,
    SC_IC_PRIVACY,
    SC_IC_SCAN,
    SC_IC_FOLDER,
    SC_IC_CHIP,
    SC_IC_GEAR,
};
_Static_assert(sizeof(home_icons) / sizeof(home_icons[0])
               == sizeof(home_labels) / sizeof(home_labels[0]),
               "every section needs exactly one icon");

static sc_icon_id_t home_icon(uint8_t idx)
{
    return (idx < home_rows()) ? home_icons[idx] : SC_ICON_COUNT;
}

static const sc_page_t page_home = {
    .title     = "SNIFFCHECK",
    .row_count = home_rows,
    .row_text  = home_row_text,
    .on_row    = home_tap,
    .row_icon  = home_icon,
};

const sc_page_t *sc_adv_home_page(void) { return &page_home; }

const sc_page_t *sc_adv_tour_open(uint8_t what)
{
    switch (what) {
    case 0:  return &page_home;
    case 1:  return open_view_named("SUMMARY", "Not built yet.");
    case 2:  return &page_sum_cfg;
    case 3:  return &page_wifi;
    case 4:  return &page_ble;
    case 5:  return sc_privacy_page();
    case 6:  return &page_clusters_home;
    case 7:  return sc_env_cluster_page();
    case 8:  return &page_walks;
    case 9:  sc_adv_sd_invalidate(); return &page_sd;
    case 10: return &page_tools;
    case 11: return &page_settings;
    case 12: return &page_motion;
    case 13: return &page_theme;

    case 14: sc_adv_tour_run_scan(); return NULL;
    case 15: sc_adv_tour_open_basic(); return NULL;

    case 16: return wifi_tap(0);
    case 17: return ble_tap(0);

    case 18: return &page_canary;
    case 19: return &page_theme_pick;
    default: return NULL;
    }
}
