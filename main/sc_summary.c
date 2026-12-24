
#include "sc_summary.h"
#include "sc_summary_cfg.h"
#include "env_learn.h"
#include "sc_motion.h"
#include "display.h"
#include "analyzer.h"
#include "capture_writer.h"
#include "physical_device_cluster.h"
#include "eui_db.h"
#include "ble_advise.h"
#include "pcap_capture.h"

#include <stdio.h>
#include <string.h>

extern const environment_indicators_t *app_env_indicators(void);

#define SUM_ROW_H   10
#define SUM_Y0      (UI_WIN_Y + 1)
#define SUM_ROWS    ((UI_WIN_Y1 - SUM_Y0) / SUM_ROW_H)

#define SUM_NUM_COLS  5
#define SUM_NUM_X     (UI_WIN_X1 - SUM_NUM_COLS * 6)
#define SUM_LBL_COLS  9
#define SUM_BAR_X     (UI_WIN_X + SUM_LBL_COLS * 6 + 3)
#define SUM_BAR_W     (SUM_NUM_X - SUM_BAR_X - 3)

static int sum_y(int row) { return SUM_Y0 + row * SUM_ROW_H; }

static void sum_stat(int row, const char *label, const char *value, uint16_t col)
{
    if (row < 0 || row >= SUM_ROWS) return;
    const int y = sum_y(row);

    int right = UI_WIN_X1;
    if (value && value[0]) {
        char v[16];
        strlcpy(v, value, sizeof(v));
        display_fit_cols(v, sizeof(v), 10);
        int vw = (int)strlen(v) * 6;
        display_draw_string(UI_WIN_X1 - vw, y, v, col, UI_THEME_BG, 1);
        right = UI_WIN_X1 - vw - 6;
    }

    if (label && label[0]) {
        char l[40];
        strlcpy(l, label, sizeof(l));
        display_fit_cols(l, sizeof(l), (right - UI_WIN_X) / 6);
        display_draw_string(UI_WIN_X, y, l, UI_THEME_MUTED, UI_THEME_BG, 1);
    }
}

static void sum_bar(int row, const char *label, uint32_t n, uint32_t max,
                    uint16_t col)
{
    if (row < 0 || row >= SUM_ROWS) return;
    const int y = sum_y(row);

    char l[16];
    strlcpy(l, label ? label : "", sizeof(l));
    display_fit_cols(l, sizeof(l), SUM_LBL_COLS);
    display_draw_string(UI_WIN_X, y, l, UI_THEME_MUTED, UI_THEME_BG, 1);

    display_fill_rect(SUM_BAR_X, y + 1, SUM_BAR_W, 6, UI_THEME_PANEL_ALT);
    if (n && max) {
        int w = (int)(((uint64_t)SUM_BAR_W * n) / max);
        if (w < 1) w = 1;
        if (w > SUM_BAR_W) w = SUM_BAR_W;
        display_fill_rect(SUM_BAR_X, y + 1, w, 6, col);
    }

    char num[8];
    snprintf(num, sizeof(num), "%lu", (unsigned long)n);
    int nw = (int)strlen(num) * 6;
    display_draw_string(UI_WIN_X1 - nw, y, num,
                        n ? UI_THEME_INK : UI_THEME_MUTED, UI_THEME_BG, 1);
}

static void sum_note(int row, const char *text)
{
    if (row < 0 || row >= SUM_ROWS) return;
    char t[40];
    strlcpy(t, text, sizeof(t));
    display_fit_cols(t, sizeof(t), UI_COLS_FROM(UI_WIN_X));
    display_draw_string(UI_WIN_X, sum_y(row), t, UI_THEME_MUTED, UI_THEME_BG, 1);
}

typedef struct {
    uint16_t wifi, ble, ap24, ap5;
    uint16_t open_n, wps_n, pmf_n, rsn_nopmf, hidden_n;
    uint16_t t[4];
    uint16_t sig[5];
    uint16_t trackers, drones;
    uint16_t named_ble;
    int8_t   best_rssi;
    uint8_t  worst_threat;
} sum_tally_t;

static void tally(const sc_view_data_t *d, sum_tally_t *t)
{
    memset(t, 0, sizeof(*t));
    t->best_rssi = -127;

    for (uint16_t i = 0; i < d->score_count; i++) {
        const ap_score_t *a = &d->scores[i];
        if (a->suppressed) continue;

        t->wifi++;
        if (a->band_5g) t->ap5++; else t->ap24++;
        if (a->auth == WIFI_AUTH_OPEN || a->auth == WIFI_AUTH_WEP) t->open_n++;
        if (a->has_wps) t->wps_n++;
        if (a->rsn_pmf_required) t->pmf_n++;
        else if (a->has_rsn)     t->rsn_nopmf++;
        if (!a->ssid[0]) t->hidden_n++;

        uint8_t lv = a->threat_level < 4 ? a->threat_level : 3;
        t->t[lv]++;
        if (lv > t->worst_threat) t->worst_threat = lv;

        if (a->rssi > t->best_rssi) t->best_rssi = a->rssi;
        t->sig[a->rssi >= -50 ? 0 : a->rssi >= -60 ? 1 :
               a->rssi >= -70 ? 2 : a->rssi >= -80 ? 3 : 4]++;
    }

    if (!d->ble) return;
    for (uint16_t i = 0; i < d->ble->count; i++) {
        const ble_device_t *b = &d->ble->devices[i];
        t->ble++;
        if (b->name[0]) t->named_ble++;
        if (capture_tracker_kind(b)) t->trackers++;
        if (b->drone.id[0]) t->drones++;

        uint8_t lv = b->threat_level < 4 ? b->threat_level : 3;
        t->t[lv]++;
        if (lv > t->worst_threat) t->worst_threat = lv;

        if (b->rssi > t->best_rssi) t->best_rssi = b->rssi;
        t->sig[b->rssi >= -50 ? 0 : b->rssi >= -60 ? 1 :
               b->rssi >= -70 ? 2 : b->rssi >= -80 ? 3 : 4]++;
    }
}

static uint16_t threat_colour(uint8_t tier)
{
    switch (tier) {
    case 0:  return UI_THEME_SAFE;
    case 1:  return UI_THEME_OK;
    case 2:  return UI_THEME_CAUTION;
    default: return UI_THEME_AVOID;
    }
}

static const char *threat_word_of(uint8_t tier)
{
    static const char *const w[4] = { "none", "low", "medium", "high" };
    return w[tier < 4 ? tier : 3];
}

typedef struct {
    const char *title;
    bool (*has)(const sc_view_data_t *d, const sum_tally_t *t);
    void (*draw)(const sc_view_data_t *d, const sum_tally_t *t);
} sum_block_t;

static bool any_records(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; return (t->wifi + t->ble) > 0;
}

static void draw_verdict(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    const uint16_t col = threat_colour(t->worst_threat);
    char line[24];
    snprintf(line, sizeof(line), "%s", threat_word_of(t->worst_threat));

    display_fill_rect(UI_WIN_X, sum_y(0), UI_WIN_W - 1, 20, col);
    display_draw_string(UI_WIN_X + 3, sum_y(0) + 3, "worst threat",
                        UI_THEME_ONACC, col, 1);
    display_draw_string(UI_WIN_X + 3, sum_y(0) + 12, line, UI_THEME_ONACC, col, 1);

    char buf[24];
    snprintf(buf, sizeof(buf), "%u", (unsigned)(t->wifi + t->ble));
    sum_stat(3, "records", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%d dBm", (int)t->best_rssi);
    sum_stat(4, "strongest", buf, UI_THEME_INK);
    sum_note(6, "worst of every record seen");
}

static void draw_tiles(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    char buf[16];
    int r = 0;

    snprintf(buf, sizeof(buf), "%u", (unsigned)t->wifi);
    sum_stat(r++, "Wi-Fi", buf, UI_THEME_WIFI);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->ble);
    sum_stat(r++, "Bluetooth", buf, UI_THEME_BLE);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->ap24);
    sum_stat(r++, "2.4 GHz APs", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->ap5);
    sum_stat(r++, "5 GHz APs", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->trackers);
    sum_stat(r++, "trackers", buf, t->trackers ? UI_THEME_TRACK : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->drones);
    sum_stat(r++, "drones", buf, t->drones ? UI_THEME_DRONE : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)pdc_cluster_count());
    sum_stat(r++, "clusters", buf, UI_THEME_INK);
}

static bool has_crowd(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    return analyzer_last_crowd() != NULL;
}

static void draw_crowd(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    const crowd_estimate_t *c = analyzer_last_crowd();
    if (!c) return;

    static const char *const word[] = { "Quiet", "Few", "Some", "Busy", "Crowded" };
    static const uint8_t tone[] = { 0, 0, 1, 2, 3 };
    uint8_t b = c->bucket < 5 ? c->bucket : 4;

    char buf[24];
    sum_stat(0, "RF crowd", word[b], threat_colour(tone[b]));

    snprintf(buf, sizeof(buf), "%u", (unsigned)(t->wifi + t->ble));
    sum_stat(1, "devices seen", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u", (unsigned)c->ble_person_devices);
    sum_stat(2, "mobile-like", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u", (unsigned)c->probe_reqs);
    sum_stat(3, "probe reqs", buf, UI_THEME_INK);

    if (c->people_high) {
        snprintf(buf, sizeof(buf), "%u-%u",
                 (unsigned)c->people_low, (unsigned)c->people_high);
        sum_stat(4, "people (est)", buf, UI_THEME_INK);
    }

    sum_note(6, "estimate, not a count");
}

static bool has_place(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;

    return true;
}

static void draw_place(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    env_status_t e;
    env_learn_status(&e);
    char buf[32];
    int r = 0;

    if (!env_learn_is_enabled()) {
        sum_stat(r++, "Recognition", "off", UI_THEME_DEAD);
        sum_note(r + 1, "Settings > Environment");
        sum_note(r + 3, "off is not 'nowhere'");
        return;
    }

    if (e.cur < 0) {
        sum_stat(r++, "Here", "not placed", UI_THEME_MUTED);
        snprintf(buf, sizeof(buf), "%u", (unsigned)e.count);
        sum_stat(r++, "Known places", buf, UI_THEME_MUTED);

        snprintf(buf, sizeof(buf), "%s", sc_motion_label(sc_motion_state()));
        sum_stat(r++, "Movement", buf,
                 sc_motion_is_settled() ? UI_THEME_MUTED : UI_THEME_CAUTION);
        sum_note(r + 1, sc_motion_is_settled() ? "no stored place matched"
                                               : "not learning while moving");
        return;
    }

    sum_stat(r++, "Here",
             e.label[0] ? e.label : (e.is_new ? "somewhere new" : "(unnamed)"),
             e.known ? UI_THEME_OK : UI_THEME_MUTED);
    sum_stat(r++, "Recognised", e.known ? "yes" : "not yet",
             e.known ? UI_THEME_OK : UI_THEME_CAUTION);

    snprintf(buf, sizeof(buf), "%u%%", (unsigned)e.similarity);
    sum_stat(r++, "Match", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u%%", (unsigned)e.quality);
    sum_stat(r++, "Confidence", buf, UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%lu", (unsigned long)e.scans);
    sum_stat(r++, "Scans here", buf, UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)e.count);
    sum_stat(r++, "Known places", buf, UI_THEME_MUTED);

    snprintf(buf, sizeof(buf), "%s%s", sc_motion_label(sc_motion_state()),
             sc_motion_is_manual() ? " (set)" : "");
    sum_stat(r++, "Movement", buf,
             sc_motion_is_settled() ? UI_THEME_OK : UI_THEME_CAUTION);

    sum_note(6, sc_motion_is_settled()
                    ? (e.known ? "matched on nearby landmarks"
                               : "needs a few more scans")
                    : "not learning while this is moving");
}

static bool has_env(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    const environment_indicators_t *e = app_env_indicators();
    return e && (e->public_safety_high || e->camera_count || e->medical_count);
}

static void draw_env(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    const environment_indicators_t *e = app_env_indicators();
    if (!e) return;

    static const char *const cw[] = { "weak", "med", "strong" };
    #define CONF_W(c) (cw[(c) >= 70 ? 2 : (c) >= 50 ? 1 : 0])

    char buf[24];
    int r = 0;

    if (e->public_safety_high) {
        if (e->public_safety_low == e->public_safety_high)
            snprintf(buf, sizeof(buf), "~%u", (unsigned)e->public_safety_high);
        else
            snprintf(buf, sizeof(buf), "%u-%u",
                     (unsigned)e->public_safety_low, (unsigned)e->public_safety_high);
        sum_stat(r++, "Public safety", buf, UI_THEME_CAUTION);
        sum_stat(r++, "  confidence", CONF_W(e->public_safety_conf), UI_THEME_MUTED);
    }
    if (e->camera_count) {
        snprintf(buf, sizeof(buf), "%u", (unsigned)e->camera_count);
        sum_stat(r++, "Cameras", buf, UI_THEME_CAUTION);
        sum_stat(r++, "  confidence", CONF_W(e->camera_conf), UI_THEME_MUTED);
    }
    if (e->medical_count) {
        snprintf(buf, sizeof(buf), "%u", (unsigned)e->medical_count);
        sum_stat(r++, "Medical/EMS", buf, UI_THEME_INK);
        sum_stat(r++, "  confidence", CONF_W(e->medical_conf), UI_THEME_MUTED);
    }
    sum_note(6, "inferred, not confirmed");
    #undef CONF_W
}

static void draw_threat(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    uint16_t max = 0;
    for (int i = 0; i < 4; i++) if (t->t[i] > max) max = t->t[i];

    for (int i = 0; i < 4; i++)
        sum_bar(i, threat_word_of((uint8_t)i), t->t[i], max, threat_colour((uint8_t)i));

    sum_note(5, "every Wi-Fi + BLE record");
}

static void draw_signal(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    static const char *const lbl[5] = { ">= -50", "-50..60", "-60..70",
                                        "-70..80", "< -80" };
    static const uint8_t tone[5] = { 0, 1, 2, 3, 3 };

    uint16_t max = 0;
    for (int i = 0; i < 5; i++) if (t->sig[i] > max) max = t->sig[i];
    for (int i = 0; i < 5; i++)
        sum_bar(i, lbl[i], t->sig[i], max,
                i == 4 ? UI_THEME_MUTED : threat_colour(tone[i]));

    sum_note(6, "dBm, nearer is stronger");
}

static void draw_spectrum(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    uint16_t obs = (uint16_t)(t->wifi + t->ble);
    uint16_t band = (uint16_t)(t->ap24 + t->ap5);

    sum_bar(0, "Wi-Fi", t->wifi, obs, UI_THEME_WIFI);
    sum_bar(1, "BLE",   t->ble,  obs, UI_THEME_BLE);
    sum_bar(3, "2.4 GHz", t->ap24, band ? band : 1, UI_THEME_WIFI);
    sum_bar(4, "5 GHz",   t->ap5,  band ? band : 1, UI_THEME_DRONE);

    sum_note(6, "2.4 + 5 GHz only on C5");
}

static bool has_sec(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; return t->wifi > 0;
}

static void draw_sec(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d;
    char buf[16];
    int r = 0;

    snprintf(buf, sizeof(buf), "%u", (unsigned)t->open_n);
    sum_stat(r++, "Open / WEP", buf, t->open_n ? UI_THEME_AVOID : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->wps_n);
    sum_stat(r++, "WPS enabled", buf, t->wps_n ? UI_THEME_CAUTION : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->pmf_n);
    sum_stat(r++, "PMF required", buf, UI_THEME_SAFE);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->rsn_nopmf);
    sum_stat(r++, "RSN, no PMF", buf,
             t->rsn_nopmf ? UI_THEME_CAUTION : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%u", (unsigned)t->hidden_n);
    sum_stat(r++, "hidden SSID", buf, UI_THEME_MUTED);

    sum_note(6, "PMF: lower bound (sampled)");
}

static void draw_mix(const sc_view_data_t *d, const sum_tally_t *t)
{
    enum { B_AP, B_PHONE, B_COMPUTER, B_WEAR, B_IOT, B_VEHICLE, B_OTHER, B_N };
    static const char *const lbl[B_N] = { "AP/infra", "phones", "computers",
                                          "wearables", "IoT", "vehicles",
                                          "unclassified" };
    uint16_t n[B_N] = {0};

    for (uint16_t i = 0; i < d->score_count; i++) {
        const ap_score_t *a = &d->scores[i];
        if (a->suppressed) continue;
        n[B_AP]++;
    }
    if (d->ble) {
        for (uint16_t i = 0; i < d->ble->count; i++) {
            switch (ble_effective_class_certain(&d->ble->devices[i])) {
            case EUI_CLASS_PHONE: case EUI_CLASS_MOBILE:        n[B_PHONE]++;    break;
            case EUI_CLASS_LAPTOP: case EUI_CLASS_TABLET:       n[B_COMPUTER]++; break;
            case EUI_CLASS_WEARABLE: case EUI_CLASS_SMART_GLASSES: case EUI_CLASS_AUDIO:      n[B_WEAR]++;     break;
            case EUI_CLASS_IOT_HUB: case EUI_CLASS_IOT_LEAF:
            case EUI_CLASS_BEACON:                              n[B_IOT]++;      break;
            case EUI_CLASS_VEHICLE: case EUI_CLASS_AUTOMOTIVE:  n[B_VEHICLE]++;  break;
            default:                                            n[B_OTHER]++;    break;
            }
        }
    }

    uint16_t tot = (uint16_t)(t->wifi + t->ble);
    if (!tot) tot = 1;
    for (int i = 0; i < B_N && i < SUM_ROWS - 1; i++)
        sum_bar(i, lbl[i], n[i], tot, UI_THEME_WIFI);
}

static bool has_pcap(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    const pcap_meta_t *m = pcap_capture_meta();
    return m && m->ran;
}

static void draw_pcap(const sc_view_data_t *d, const sum_tally_t *t)
{
    (void)d; (void)t;
    const pcap_meta_t *m = pcap_capture_meta();
    if (!m) return;

    char buf[16];
    snprintf(buf, sizeof(buf), "%lu", (unsigned long)m->packets);
    sum_stat(0, "packets", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%lu KB", (unsigned long)(m->bytes / 1024));
    sum_stat(1, "captured", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%u", (unsigned)m->channel_count);
    sum_stat(2, "channels", buf, UI_THEME_INK);
    snprintf(buf, sizeof(buf), "%lus", (unsigned long)m->duration_s);
    sum_stat(3, "duration", buf, UI_THEME_INK);

    snprintf(buf, sizeof(buf), "%lu", (unsigned long)m->dropped);
    sum_stat(4, "dropped", buf, m->dropped ? UI_THEME_CAUTION : UI_THEME_MUTED);
    snprintf(buf, sizeof(buf), "%lu", (unsigned long)m->truncated);
    sum_stat(5, "truncated", buf, m->truncated ? UI_THEME_CAUTION : UI_THEME_MUTED);
}

static const sum_block_t s_blocks[] = {
    { "VERDICT",     any_records, draw_verdict  },
    { "AT A GLANCE", any_records, draw_tiles    },
    { "RF ESTIMATE", has_crowd,   draw_crowd    },
    { "WHERE YOU ARE", has_place, draw_place    },
    { "SURROUNDINGS", has_env,     draw_env      },
    { "THREATS",     any_records, draw_threat   },
    { "SIGNAL",      any_records, draw_signal   },
    { "RF SPECTRUM", any_records, draw_spectrum },
    { "SECURITY",    has_sec,     draw_sec      },
    { "DEVICE MIX",  any_records, draw_mix      },
    { "CAPTURE",     has_pcap,    draw_pcap     },
};
#define BLOCK_N ((uint8_t)(sizeof(s_blocks) / sizeof(s_blocks[0])))

_Static_assert(BLOCK_N <= SUM_BLOCK_MAX,
               "s_blocks[] outgrew SUM_BLOCK_MAX — bump it in sc_summary_cfg.h");

const char *sc_summary_block_title(uint8_t block)
{
    return block < BLOCK_N ? s_blocks[block].title : NULL;
}

uint8_t sc_summary_block_count(void) { return BLOCK_N; }

static const sum_block_t *block_for(uint8_t page)
{
    uint8_t b = sc_summary_cfg_at(page);
    return b < BLOCK_N ? &s_blocks[b] : NULL;
}

static bool has_hidden_page(void) { return sc_summary_cfg_hidden() > 0; }

uint8_t sc_summary_pages(const sc_view_data_t *d)
{
    (void)d;
    uint8_t n = (uint8_t)(sc_summary_cfg_shown() + (has_hidden_page() ? 1 : 0));

    return n ? n : 1;
}

static void draw_hidden(void)
{
    uint8_t n = sc_summary_cfg_hidden();
    int row = 0;

    sum_note(row++, "Turned off in Customize:");
    for (uint8_t i = 0; i < n && row < SUM_ROWS; i++) {
        uint8_t b = sc_summary_cfg_hidden_at(i);
        if (b >= BLOCK_N) continue;
        display_draw_string(UI_WIN_X, sum_y(row++), s_blocks[b].title,
                            UI_THEME_DEAD, UI_THEME_BG, 1);
    }
    if (row < SUM_ROWS)
        sum_note(row, "Settings > Customize summary");
}

void sc_summary_render(const sc_view_data_t *d, uint8_t page)
{
    sum_tally_t t;
    tally(d, &t);

    const sum_block_t *b = block_for(page);

    display_page_begin();

    if (!b && has_hidden_page() && page == sc_summary_cfg_shown()) {
        char nb[8];
        snprintf(nb, sizeof(nb), "%u/%u", (unsigned)(page + 1),
                 (unsigned)sc_summary_pages(d));
        display_draw_title("HIDDEN", nb);
        draw_hidden();
        return;
    }

    if (!b) {
        display_draw_title("SUMMARY", NULL);
        display_draw_string(UI_WIN_X, SUM_Y0 + SUM_ROW_H, "No scan yet.",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    if (!b->has(d, &t)) {
        char nb[8];
        snprintf(nb, sizeof(nb), "%u/%u", (unsigned)(page + 1),
                 (unsigned)sc_summary_pages(d));
        display_draw_title(b->title, nb);
        display_draw_string(UI_WIN_X, SUM_Y0 + SUM_ROW_H,
                            any_records(d, &t) ? "Nothing to show."
                                               : "No scan yet.",
                            UI_THEME_DEAD, UI_THEME_BG, 1);
        display_draw_string(UI_WIN_X, SUM_Y0 + SUM_ROW_H * 2,
                            any_records(d, &t) ? "This scan found none."
                                               : "Run a scan first.",
                            UI_THEME_MUTED, UI_THEME_BG, 1);
        return;
    }

    char badge[8];
    snprintf(badge, sizeof(badge), "%u/%u",
             (unsigned)(page + 1), (unsigned)sc_summary_pages(d));
    display_draw_title(b->title, badge);

    b->draw(d, &t);
}
